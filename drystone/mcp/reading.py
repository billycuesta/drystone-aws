"""Project-scoped phase and evidence tools for the audit MCP server."""

import asyncio
import functools
import json
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import suppress
from contextvars import ContextVar
from dataclasses import replace
from difflib import get_close_matches
from hashlib import sha256
from itertools import chain, pairwise
from pathlib import Path
from typing import NamedTuple, TypeVar

from mcp.server.context import CallNext, HandlerResult, ServerMiddleware, ServerRequestContext
from mcp.server.mcpserver import MCPServer
from mcp.types import CallToolResult, TextContent
from pydantic import StrictInt

from drystone.ai.evidence_reader import (
    READ_EVIDENCE_CHAR_LIMIT,
    EvidenceReadError,
    EvidenceRequest,
)
from drystone.ai.evidence_reader import (
    read_evidence as read_saved_evidence,
)
from drystone.ai.safety import CredentialLeakError, untrusted_block
from drystone.audit.deployment_chain_archive import PIPELINES, PROJECTS
from drystone.audit.ecs_archive import ECS_DEFINITIONS_KEY, ECS_TASKS_KEY
from drystone.audit.eks_clusters_archive import KEY as EKS_CLUSTERS_KEY
from drystone.audit.public_storage_archive import BUCKET_ACCESS as DATA_STORE_LOCATIONS
from drystone.audit.store_settings_archive import BUCKETS as DATA_STORE_BUCKET_SETTINGS
from drystone.collect.aws.backup_store_settings import (
    PROTECTED_RESOURCES as BACKUP_PROTECTED,
)
from drystone.collect.aws.inspector_coverage import COVERAGE_KEY as SCAN_COVERAGE_KEY
from drystone.collect.aws.inspector_coverage import STATUS_KEY as INSPECTOR_STATUS_KEY
from drystone.collect.aws.inspector_findings import FINDINGS_KEY as VULNERABILITIES_KEY
from drystone.collect.aws.inventory import REGIONAL_TYPES as KMS_ACTIVITY_INVENTORY
from drystone.core.evidence import EvidenceEntry, SnapshotManifest
from drystone.core.patterns import AWS_REGION
from drystone.facts import alert_chain, detection, log_sources
from drystone.facts import key_inventory as kms_inventory
from drystone.facts import key_policies as kms_policy
from drystone.facts import log_protection as protection
from drystone.facts import log_retention_trails as trail_retention
from drystone.facts import log_trails as trail_log
from drystone.facts import macie_discovery as discovery
from drystone.facts import managed_secrets as managed
from drystone.facts import plaintext_credentials as credentials
from drystone.facts import retention_expiry as retention
from drystone.facts import shared_accounts as sharing
from drystone.facts import store_access_routes as data_routes
from drystone.facts.backups_recovery import BACKUPS_KEYS as RECOVERY_KEYS
from drystone.facts.backups_recovery import CATEGORY as RECOVERY_CATEGORY
from drystone.facts.backups_recovery import READABLE as RECOVERY_READABLE
from drystone.facts.backups_recovery import backups_recovery
from drystone.facts.certificates import GLOBAL_KEYS as GLOBAL_CERTIFICATE_KEYS
from drystone.facts.containers import CATEGORY as CONTAINERS_CATEGORY
from drystone.facts.containers import FACT as CONTAINERS_FACT
from drystone.facts.containers import containers
from drystone.facts.data_store_inventory import BUCKETS as DATA_STORE_BUCKETS
from drystone.facts.data_store_inventory import FACT as DATA_STORE_INVENTORY_FACT
from drystone.facts.data_store_inventory import REGIONAL_STORES as REGIONAL_DATA_STORES
from drystone.facts.data_store_inventory import REGIONS as DATA_STORE_REGIONS
from drystone.facts.data_store_inventory import data_store_inventory, enabled_region_coverage
from drystone.facts.deployment_chain import FACT as DEPLOYMENT_CHAIN_FACT
from drystone.facts.deployment_chain import deployment_chain
from drystone.facts.edge_protection import GLOBAL_KEYS as GLOBAL_EDGE_KEYS
from drystone.facts.edge_protection import cloudfront_tls_rows
from drystone.facts.exposure import ITEM_FACTS as EXPOSURE_ITEMS
from drystone.facts.exposure import SOURCE_KEYS as EXPOSURE_SOURCES
from drystone.facts.iam.administrative_permissions import (
    EVIDENCE_KEYS as ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS,
)
from drystone.facts.iam.broad_permissions_fact import (
    EVIDENCE_KEYS as BROAD_PERMISSIONS_EVIDENCE_KEYS,
)
from drystone.facts.iam.cross_account_trust import (
    EVIDENCE_KEYS as CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS,
)
from drystone.facts.iam.data_access_permissions import BUCKET_POLICIES_KEY, DataAccessCitation
from drystone.facts.iam.data_access_permissions import REGIONAL_KEYS as DATA_ACCESS_REGIONAL_KEYS
from drystone.facts.iam.ecs_workload_roles import ecs_task_records
from drystone.facts.iam.identities import EVIDENCE_KEYS as IDENTITY_EVIDENCE_KEYS
from drystone.facts.iam.permission_summary import (
    COUNT_SCOPE,
    FAMILIES,
    PRIMARY_ROWS,
    PermissionSummary,
    broad_assignee_routes,
    broad_policy_assignees,
    broad_signal,
)
from drystone.facts.iam.permissions_limits import EVIDENCE_KEYS as PERMISSIONS_LIMITS_EVIDENCE_KEYS
from drystone.facts.iam.policy_assignments import EVIDENCE_KEYS as POLICY_ASSIGNMENT_EVIDENCE_KEYS
from drystone.facts.iam.role_trust import EVIDENCE_KEYS as ROLE_TRUST_EVIDENCE_KEYS
from drystone.facts.iam.trail_destinations import EVIDENCE_KEYS as TRAIL_DESTINATION_KEYS
from drystone.facts.iam.trail_destinations import TrailDestinationCitation, TrailDestinationSources
from drystone.facts.iam.trail_destinations import trail_destinations as trail_destination_review
from drystone.facts.iam.workload_roles import AUTHORIZATION_KEY, EC2_KEY, LAMBDA_KEY, workload_roles
from drystone.facts.images_and_patches import FACT as IMAGES_AND_PATCHES_FACT
from drystone.facts.images_and_patches import (
    INSTANCE_IMAGES,
    PATCH_STATES,
    images_and_patches,
    repository_controls,
)
from drystone.facts.images_and_patches import (
    REPOSITORIES as IMAGE_REPOSITORIES,
)
from drystone.facts.instance_access import FACT as INSTANCE_ACCESS_FACT
from drystone.facts.instance_access import KEY_PAIRS, MANAGED, OLD_KEY_DAYS, instance_access
from drystone.facts.instance_metadata import FACT as INSTANCE_METADATA_FACT
from drystone.facts.instance_metadata import instance_metadata
from drystone.facts.inventory import observed_outside_region_counts
from drystone.facts.known_vulnerabilities import CATEGORY as VULNERABILITIES_CATEGORY
from drystone.facts.known_vulnerabilities import EXPOSED as EXPOSED_VULNERABILITY
from drystone.facts.known_vulnerabilities import (
    EXPOSURE_INVENTORY_KEYS,
    EXPOSURE_SOURCE_KEYS,
    exposure_scope,
    internet_exposure,
    known_vulnerabilities,
    vulnerability_order,
)
from drystone.facts.known_vulnerabilities import FACT as VULNERABILITIES_FACT
from drystone.facts.known_vulnerabilities import RANK as VULNERABILITY_RANK
from drystone.facts.labels import INVENTORY_LABELS
from drystone.facts.load_balancer_exposure import V2 as ELBV2_KEY
from drystone.facts.load_balancer_exposure import listings as balancer_listings
from drystone.facts.network_paths.endpoints import records
from drystone.facts.orphaned_dns import GLOBAL_KEYS as GLOBAL_DNS_KEYS
from drystone.facts.phase_facts import (
    ADMINISTRATIVE_PERMISSIONS_FACT,
    AUTHENTICATION_FACT,
    BROAD_PERMISSIONS_FACT,
    CREDENTIALS_FACT,
    CROSS_ACCOUNT_TRUST_FACT,
    DATA_ACCESS_PERMISSIONS_FACT,
    EXTERNAL_ACCESS_FACT,
    IDENTITIES_FACT,
    PERMISSIONS_LIMITS_FACT,
    POLICY_ASSIGNMENTS_FACT,
    PRIVILEGE_CHANGE_FACT,
    ROLE_TRUST_FACT,
    SECURITY_CONTROL_PERMISSIONS_FACT,
    WORKLOAD_ROLES_FACT,
    FactError,
    fact_summaries,
    run_fact,
)
from drystone.facts.public_storage import GLOBAL_KEYS as GLOBAL_STORAGE_KEYS
from drystone.facts.runtime_inventory import FACT as RUNTIME_INVENTORY_FACT
from drystone.facts.runtime_inventory import RUNTIME_TYPES, runtime_inventory, support_sources
from drystone.facts.scan_coverage import CATEGORY as SCAN_GAP_CATEGORY
from drystone.facts.scan_coverage import (
    ECR_TYPES,
    REGISTRY_SCANNING,
    registry_scanning,
    scan_coverage,
    scan_gaps,
)
from drystone.facts.scan_coverage import FACT as SCAN_COVERAGE_FACT
from drystone.facts.scan_coverage import LAMBDA as SCAN_LAMBDA
from drystone.facts.segmentation import ITEM_FACTS as SEGMENTATION_ITEMS
from drystone.facts.segmentation import SOURCE_KEYS as SEGMENTATION_SOURCES
from drystone.facts.segmentation_security_groups import (
    GROUP_INVENTORY,
    with_security_group_inventory,
)
from drystone.facts.segmentation_sensitive import INVENTORY_TYPES as SENSITIVE_INVENTORY
from drystone.facts.segmentation_services import BUCKETS, ENDPOINT_INVENTORY
from drystone.facts.store_encryption import (
    EXTRA_KEYS as ENCRYPTION_EXTRA_KEYS,
)
from drystone.facts.store_encryption import (
    GAPS as ENCRYPTION_GAPS,
)
from drystone.facts.store_encryption import (
    REST,
    SETTINGS,
    TRANSIT,
    TRANSIT_SETTINGS,
    store_encryption,
)
from drystone.facts.tables import EvidenceTable, Origin, _sources, render_text, tables_for_point
from drystone.facts.workload_code_changes import FACT as WORKLOAD_CODE_CHANGES_FACT
from drystone.facts.workload_code_changes import (
    IAM_KEYS as CHANGE_IAM_KEYS,
)
from drystone.facts.workload_code_changes import (
    REPO_POLICIES,
    REPOS,
    action_groups,
    workload_code_changes,
)
from drystone.facts.workload_inventory import FACT as WORKLOAD_INVENTORY_FACT
from drystone.facts.workload_inventory import (
    SIGNAL_TYPES,
    TEMPLATES_KEY,
    WORKLOAD_TYPES,
    InventoryRow,
    workload_inventory,
)
from drystone.facts.workload_role_sharing import FACT as WORKLOAD_ROLE_SHARING_FACT
from drystone.facts.workload_role_sharing import workload_role_sharing
from drystone.logbook.citations import (
    MANIFEST_KEY,
    ArtefactCitation,
    Citation,
    SnapshotCitation,
    _read_regular,
    check_citation,
    read_citation_text,
    read_snapshot_entry,
)
from drystone.logbook.models import (
    Finding,
    ItemBasis,
    ItemReviewed,
    LogbookError,
    PhaseClosed,
    ProposedFinding,
    ScopeDecision,
    SnapshotCollected,
)
from drystone.logbook.store import LogbookView, append, append_proposals, read_logbook
from drystone.mcp.audit_identity import (
    NO_RECORDED_IDENTITY,
    AuditIdentityCitation,
    collecting_identity,
    resolve_audit_identity,
)
from drystone.mcp.auto_items import (
    address_identity,
    proposed_certificate_applicability,
    proposed_managed_applicability,
    proposed_port_applicability,
    try_address_identity,
)
from drystone.mcp.i18n import engine_text
from drystone.mcp.predefined_findings import (
    _append_proposal,
    managed_attribution_lines,
    propose_predefined_findings,
    segmentation_finding_line,
)
from drystone.mcp.scribe.language import audit_language
from drystone.mcp.scribe.privacy import live_citation_token
from drystone.mcp.scribe.refusals import claim_refusal_notice, unresolved_item_refusals
from drystone.phases.loader import (
    get_item_title,
    get_phase,
    get_phase_title,
    list_phases,
    matching_phase_ids,
)
from drystone.phases.models import CatalogError, Item, Phase
from drystone.phases.progress import (
    PhaseStatus,
    PhaseSummary,
    ProgressError,
    require_phase_prerequisite,
    start_phase,
    summarize_phase,
)
from drystone.phases.progress import phase_status as phase_lifecycle_status
from drystone.privacy.gate import PrivacyLeakError, mask_for_model, model_gate
from drystone.privacy.redact import neutralize_untrusted
from drystone.project.credential_key import (
    clean_stale_credential_keys,
    create_credential_marker_key,
    read_credential_marker_key,
)
from drystone.project.models import ProjectLanguage, ProjectModel, resolve_project_language
from drystone.project.snapshots import (
    RegionalCaptureEvidence,
    SnapshotView,
    current_account_inventory_sources,
    current_full_capture_regions,
    current_full_collected_global_sources,
    current_full_regional_sources,
    current_linked_inventory,
    current_snapshot,
)
from drystone.project.store import ProjectError, load_project, project_dir, save_project

ITEM_BASIS_LABEL: dict[ItemBasis, str] = {
    "evidence": "evidence",
    "auditor_declaration": "auditor declaration",
    "not_applicable": "not applicable",
    "limitation": "limitation",
}

_PHASE_PAYLOAD_LIMIT = 16_000
_EVIDENCE_PAGE_PAYLOAD = 3500
_EVIDENCE_PAGE_LIMIT = 4096
# Room kept free for the long-read line that a multi-page read appends (at most ~130 characters).
_LONG_READ_RESERVE = 160
_EVIDENCE_SOURCE = "evidence"
_INDEX_SOURCE = "evidence index"
_FACT_SOURCE = "phase facts"
_IAM_FACTS_WITH_REPORTED_EVIDENCE = (
    ADMINISTRATIVE_PERMISSIONS_FACT,
    AUTHENTICATION_FACT,
    BROAD_PERMISSIONS_FACT,
    CREDENTIALS_FACT,
    CROSS_ACCOUNT_TRUST_FACT,
    DATA_ACCESS_PERMISSIONS_FACT,
    EXTERNAL_ACCESS_FACT,
    PERMISSIONS_LIMITS_FACT,
    POLICY_ASSIGNMENTS_FACT,
    PRIVILEGE_CHANGE_FACT,
    ROLE_TRUST_FACT,
    SECURITY_CONTROL_PERMISSIONS_FACT,
)
_INDEX_HEADER = "Evidence type | Key | Region: status"
_INDEX_ROWS_PER_PAGE = 12
_INDEX_REGIONS_PER_ROW = 6
_TOPIC_ITEMS = {
    "regions": "1.3",
    "resources": "1.4",
    "network": "1.5",
    "security_services": "1.6",
    "coverage": "1.7",
}
_TRUNCATED = "\n[truncated]"
_REFERENCE_PREFIX = (
    r"(?:(?P<token>\[\[evidence:)|(?<=Sources: )|(?<=; ))"
    r"(?P<snapshot>[A-Za-z0-9_.-]+)/(?P<key>[a-z0-9_/-]+)@(?P<region>[a-z0-9-]+)"
)
_EVIDENCE_REFERENCE = re.compile(_REFERENCE_PREFIX + r"(?(token)\]\]|(?=, |; |\n|$))")
# A list reference can end at a JSON quote or acquire an end-of-line at a page break.
_CITATION_LIKE = re.compile(_REFERENCE_PREFIX + r"(?(token)\]\])")


class _FactRow(NamedTuple):
    body: str
    footer: str = ""
    emitted: frozenset[str] = frozenset()
    span: tuple[int, int] | None = None


def _gate_citation(citation: SnapshotCitation) -> None:
    # Gate fields individually: the joined timestamp and path can resemble an access secret.
    for field in (citation.snapshot, citation.key, citation.region):
        model_gate(field)


def _citation_marker(text: str) -> str:
    marker = "<<evidence-reference:"
    while marker in text:
        marker = "<" + marker
    return marker


def _restore_citations(value: str, marker: str, tokens: list[str]) -> str:
    return re.sub(rf"{re.escape(marker)}(\d+)>>", lambda m: tokens[int(m[1])], value)


def _neutralize_citation(match: re.Match[str]) -> str:
    # Separate the fields so masking does not mistake a joined timestamp and key for a secret.
    reference = f"{match['snapshot']} ∕ {match['key']} @ {match['region']}"
    return f"((evidence:{reference}))" if match["token"] else reference


def _shield_citations(text: str, emitted: frozenset[str]) -> tuple[str, Callable[[str], str]]:
    """Shield builder-emitted references and defuse any other citation-shaped text."""
    marker = _citation_marker(text)
    tokens: list[str] = []

    def shield(match: re.Match[str]) -> str:
        if match[0] not in emitted:
            return _neutralize_citation(match)
        try:
            citation = SnapshotCitation(
                snapshot=match["snapshot"], key=match["key"], region=match["region"]
            )
            _gate_citation(citation)
        except (ValueError, PrivacyLeakError):
            return _neutralize_citation(match)
        tokens.append(match[0])
        return f"{marker}{len(tokens) - 1}>>"

    return _CITATION_LIKE.sub(shield, text), lambda value: _restore_citations(value, marker, tokens)


def _defuse_citations(text: str) -> str:
    return _CITATION_LIKE.sub(_neutralize_citation, neutralize_untrusted(text))


def _fact_json(fact: dict, *, pretty: bool = False) -> tuple[str, frozenset[str]]:
    options = {"indent": 2, "ensure_ascii": False} if pretty else {}
    original = neutralize_untrusted(json.dumps(fact, **options))
    marker = _citation_marker(original)
    tokens: list[str] = []

    def mark(value):
        # A saved string equal to an emitted token must still be neutralized,
        # so match the builder-only types, not the token's spelling.
        if isinstance(value, (AuditIdentityCitation, TrailDestinationCitation, DataAccessCitation)):
            tokens.append(value)
            return f"{marker}{len(tokens) - 1}>>"
        if isinstance(value, dict):
            return {key: mark(child) for key, child in value.items()}
        if isinstance(value, (tuple, list)):
            return [mark(child) for child in value]
        return value

    marked = mark(fact)
    if not tokens:
        return _defuse_citations(original), frozenset()
    text = _defuse_citations(json.dumps(marked, **options))
    return _restore_citations(text, marker, tokens), frozenset(tokens)


_ACCOUNT_PRIVACY: ContextVar[tuple[Path, str, str, frozenset[str]] | None] = ContextVar(
    "account_privacy", default=None
)


def _sns_destinations(directory: Path) -> frozenset[str]:
    """Saved SNS email destinations; their addresses are shown only in detail requests."""
    try:
        view = current_snapshot(directory)
    except (OSError, ValueError):
        return frozenset()
    emails: set[str] = set()
    for (key, _region), (entry, _snapshot) in (view or {}).items():
        if key != alert_chain.TOPICS or not isinstance(entry.data, (list, tuple)):
            continue
        for row in entry.data:
            destinations = row.get("Destinations") if isinstance(row, Mapping) else None
            for destination in destinations if isinstance(destinations, (list, tuple)) else ():
                if not isinstance(destination, Mapping):
                    continue
                address = destination.get("Destination")
                if destination.get("Protocol") in ("email", "email-json") and isinstance(
                    address, str
                ):
                    emails.add(address)
    return frozenset(emails)


def _detail_requested(params: Mapping[str, object]) -> bool:
    arguments = params.get("arguments")
    return (
        params.get("name") in ("phase_facts", "read_evidence")
        and isinstance(arguments, Mapping)
        and arguments.get("detail") is True
    )


def _mask_account_text(text: str) -> str:
    scope = _ACCOUNT_PRIVACY.get()
    if scope is None:
        return text
    from drystone.privacy.account_aliases import mask_tool_accounts

    return mask_tool_accounts(text, *scope)


def _safe_text(
    text: str, *, account_id: str | None = None, emitted: frozenset[str] = frozenset()
) -> str:
    # No inline citations are trusted unless the builder explicitly supplies them.
    # The account_id keyword remains for callers; the policy no longer depends on scope.
    body, restore = _shield_citations(neutralize_untrusted(text), emitted)
    return restore(_mask_account_text(mask_for_model(body)))


def _bounded(
    text: str, limit: int, *, emitted: frozenset[str] = frozenset(), suffix: str = _TRUNCATED
) -> str:
    if len(text) <= limit:
        return text
    end = limit - len(suffix)
    if emitted:
        for match in _CITATION_LIKE.finditer(text):
            if match.start() >= end:
                break
            if match.end() > end and match[0] in emitted:
                end = match.start()
                break
    return text[:end] + suffix


def _wrapped(
    source: str,
    text: str,
    *,
    account_id: str | None = None,
    emitted: frozenset[str] = frozenset(),
) -> str:
    body, restore = _shield_citations(neutralize_untrusted(text), emitted)
    return restore(_mask_account_text(mask_for_model(untrusted_block(source, body))))


def _refusal_text(text: str) -> str:
    # Diagnostics can contain user-controlled field names. Neither snapshot nor
    # live references in a notice are Drystone evidence citations.
    return _defuse_citations(text).replace("[[file:", "[ [file:")


def _merge_refusal_notice(text: str, notice: str) -> str | None:
    # Extend a standalone untrusted payload without changing its envelope.
    # Paged evidence and footer-bearing results keep a separate notice block.
    opening, newline, rest = text.partition("\n")
    match = re.fullmatch(r'<drystone-untrusted nonce="([0-9a-f]{32})" source="([^"\n]+)">', opening)
    if not newline or match is None or match[2] in {_EVIDENCE_SOURCE, _INDEX_SOURCE, _FACT_SOURCE}:
        return None
    body, _, closing = rest.rpartition("\n")
    if closing != f'</drystone-untrusted nonce="{match[1]}">':
        return None
    # The notice has independently passed the same privacy/boundary handling.
    notice_body = notice.split("\n", 1)[1].rsplit("\n", 1)[0]
    if len(body) + len(notice_body) + 2 > _PHASE_PAYLOAD_LIMIT:
        return None
    return f"{opening}\n{notice_body}\n\n{body}\n{closing}"


def _with_refusal_notice(directory: Path) -> ServerMiddleware:
    def render(notices: Iterable[str]) -> str:
        return _wrapped("scribe refusal notice", "\n".join(_refusal_text(line) for line in notices))

    async def middleware(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        result = await call_next(ctx)
        if ctx.method != "tools/call":
            return result
        # An input-required reply is not a tool result. Keep evidence envelopes
        # and citation footers intact when adding the notice.
        if not isinstance(result, CallToolResult) and not (
            isinstance(result, dict) and result.get("resultType", "complete") == "complete"
        ):
            return result
        with suppress(OSError, ValueError, CredentialLeakError, PrivacyLeakError):
            if notice := await asyncio.to_thread(claim_refusal_notice, directory, render):
                content = TextContent(type="text", text=notice)
                if isinstance(result, CallToolResult):
                    result.content.append(content)
                else:
                    blocks = result.setdefault("content", [])
                    if len(blocks) == 1 and blocks[0].get("type") == "text":
                        merged = _merge_refusal_notice(blocks[0]["text"], notice)
                        if merged is not None:
                            blocks[0]["text"] = merged
                            return result
                    blocks.append(content.model_dump(mode="json", by_alias=True, exclude_none=True))
        return result

    return middleware


def _evidence_type_name(key: str) -> str:
    label = INVENTORY_LABELS.get(key) or INVENTORY_LABELS.get(f"inventory/{key.replace('/', '_')}")
    if label is not None:
        return label.plural
    return key.rsplit("/", 1)[-1].replace("_", " ").replace("-", " ").title()


def _citation_footer(origins: Iterable[Origin]) -> str:
    tokens = set()
    for origin in origins:
        citation = SnapshotCitation(snapshot=origin.snapshot, key=origin.key, region=origin.region)
        _gate_citation(citation)
        tokens.add(f"[[evidence:{citation.snapshot}/{citation.key}@{citation.region}]]")
    return "".join(f"\n{token}" for token in sorted(tokens))


def _render_table(table: EvidenceTable) -> tuple[str, frozenset[str]]:
    rendered = render_text(table)
    if sources := _sources(table):
        # Only the list built from row origins is provenance, not matching table cells.
        # Use the original list so MCP can gate its fields independently.
        body = _defuse_citations(rendered.rsplit("\n", 1)[0])
        emitted = frozenset(match[0] for match in _EVIDENCE_REFERENCE.finditer(sources))
        return f"{body}\n{sources}", emitted
    return _defuse_citations(rendered), frozenset()


def _audit_identity(directory: Path, project: ProjectModel) -> dict | None:
    identity = resolve_audit_identity(directory, project)
    return identity.fact_context() if identity else None


def _fact_origins(view: SnapshotView, facts: Mapping[str, dict]) -> Iterable[Origin]:
    iam_keys = {
        key
        for name in _IAM_FACTS_WITH_REPORTED_EVIDENCE
        for key in facts.get(name, {}).get("evidence_keys", ())
    }
    for (key, region), (_, snapshot) in view.items():
        # Security service summaries use all entries to determine which regions were seen.
        if (
            "drystone.facts.security_services:summarize_security_services" in facts
            or (region == "global" and key in iam_keys)
            or (IDENTITIES_FACT in facts and region == "global" and key in IDENTITY_EVIDENCE_KEYS)
            or (
                "drystone.facts.inventory:propose_inventory" in facts
                and key.startswith("inventory/")
            )
            or (
                "drystone.facts.network:build_network_map" in facts
                and region != "global"
                and key.startswith("ec2/")
            )
        ):
            yield Origin(snapshot, key, region)


def _verify_policy_assignment_sources(directory: Path, view: SnapshotView) -> None:
    for (key, region), (entry, snapshot) in view.items():
        if key in POLICY_ASSIGNMENT_EVIDENCE_KEYS:
            citation = SnapshotCitation(snapshot=snapshot, key=key, region=region)
            if read_snapshot_entry(directory, citation) != entry:
                raise ValueError("Policy assignment source could not be verified.")


def _verified_fact_view(
    directory: Path, view: SnapshotView, keys: Iterable[str]
) -> tuple[SnapshotView, frozenset[str]]:
    """Exclude unverified sources without discarding other readable evidence."""
    verified = SnapshotView(view, view.snapshot_names)
    unverified = set()
    selected = frozenset(keys)
    for (key, region), (entry, snapshot) in view.items():
        if key not in selected:
            continue
        try:
            citation = SnapshotCitation(snapshot=snapshot, key=key, region=region)
        except ValueError:
            matches = False
        else:
            matches = read_snapshot_entry(directory, citation) == entry
        if not matches:
            del verified[key, region]
            if region == "global":
                unverified.add(key)
    return verified, frozenset(unverified)


def _verified_trust_scope(
    directory: Path, view: SnapshotView, project: ProjectModel
) -> frozenset[str]:
    """Check the manifest of each cited origin, not just the current full snapshot."""
    origins: dict[str, bool] = {}
    verified = set()
    for key in CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS:
        source = view.get((key, "global"))
        if source is None:
            continue
        _, snapshot = source
        if snapshot not in origins:
            # The entry citation was already verified by _verified_fact_view.
            try:
                raw = _read_regular(
                    directory, ("snapshots", snapshot, "manifest.json"), max_bytes=65536
                )
                manifest = SnapshotManifest.model_validate_json(raw)
            except (OSError, ValueError, RecursionError):
                origins[snapshot] = False
            else:
                origins[snapshot] = (manifest.account_id, manifest.partition) == (
                    project.account_id,
                    project.partition,
                )
        if origins[snapshot]:
            verified.add(key)
    return frozenset(verified)


def _fact_label(name: str) -> str:
    # The qualified credentials name resembles a secret assignment to the model gate.
    if name == AUTHENTICATION_FACT:
        return "authentication"
    if name == ADMINISTRATIVE_PERMISSIONS_FACT:
        return "administrative_permissions"
    if name == BROAD_PERMISSIONS_FACT:
        return "broad_permissions"
    if name == EXTERNAL_ACCESS_FACT:
        return "external_access"
    if name == POLICY_ASSIGNMENTS_FACT:
        return "policy_assignments"
    if name == PERMISSIONS_LIMITS_FACT:
        return "permissions_limits"
    if name == PRIVILEGE_CHANGE_FACT:
        return "privilege_change"
    if name == SECURITY_CONTROL_PERMISSIONS_FACT:
        return "security_control_permissions"
    if name == DATA_ACCESS_PERMISSIONS_FACT:
        return "data_access_permissions"
    if name == ROLE_TRUST_FACT:
        return "role_trust"
    if name == CROSS_ACCOUNT_TRUST_FACT:
        return "cross_account_trust"
    if name == WORKLOAD_ROLES_FACT:
        return "workload_roles"
    return "credentials" if name == CREDENTIALS_FACT else name


# Phases whose saved facts withhold identity and resource names unless detail is requested.
# Phases 1 to 5 (their own tickets) and phases 6 to 9 (workloads, stores, trails, topics, network).
_NAME_WITHHELD_PHASES = frozenset(
    {
        "phase-1",
        "phase-2",
        "phase-3",
        "phase-4",
        "phase-5",
        "phase-6",
        "phase-7",
        "phase-8",
        "phase-9",
    }
)
_NAME_FIELDS = frozenset(
    {
        "name",
        "Name",
        "UserName",
        "RoleName",
        "GroupName",
        "user",
        "user_name",
        "role_name",
        "group_name",
        "LoadBalancerName",
        "DNSName",
        "FunctionName",
        "function_name",
        "BucketName",
        "Bucket",
        "bucket",
        "bucket_name",
        "TableName",
        "table_name",
        "TopicName",
        "topic_name",
        "TrailName",
        "trail_name",
        "DBInstanceIdentifier",
        "DBClusterIdentifier",
        "ClusterName",
        "cluster_name",
        "LogGroupName",
        "RepositoryName",
        "repository_name",
        "DomainName",
        "domain_name",
        "ServiceName",
        "FirewallName",
    }
)
_NAME_MAP_FIELDS = frozenset(
    {"users", "roles", "groups", "by_user", "buckets", "tables", "trails", "topics", "functions"}
)
# Tag pairs such as {"Key": "Name", "Value": "..."} carry a resource name as their value.
_NAME_TAG_TEXT = re.compile(
    r'\\?"Key\\?"\s*:\s*\\?"Name\\?"\s*,\s*\\?"Value\\?"\s*:\s*\\?"([^"\\]+)'
)
_NAME_TEXT_FIELD = re.compile(
    r'\\?"(?:' + "|".join(sorted(map(re.escape, _NAME_FIELDS))) + r')\\?"\s*:\s*\\?"'
    r'([^"\\]+)'
)
_NAME_LIST_FIELDS = frozenset(
    {"console_users", "console_users_without_mfa", "console_users_unknown_mfa"}
)
# Customer-account ARNs name identities and resources; AWS-managed policy ARNs have no account.
_CUSTOMER_ARN = re.compile(r"arn:[\w-]+:[\w-]+:[\w-]*:[0-9]{12}:[^\s,;\"'\\]*")
# AWS-managed policy ARNs name public policies (ReadOnlyAccess), so they are never withheld.
# A policy name uses only name characters, so the match stops before a following ARN.
# It must end at a name boundary and never on "arn" before ":", where a customer ARN may follow.
_AWS_POLICY_ARN = re.compile(
    r"arn:[\w-]+:iam::aws:policy/(?:[\w+=.@-]+/)*[\w+=.@-]+(?![\w+=.@/-])(?!(?<=arn):)"
)
_WITHHELD_ARN = re.compile(f"(?P<public>{_AWS_POLICY_ARN.pattern})|{_CUSTOMER_ARN.pattern}")
# Resource identifiers such as vpc-0a1b2c3d are not names, so they stay visible.
_RESOURCE_ID = re.compile(
    r"(?:vpc|subnet|sg|eni|igw|eigw|rtb|nat|acl|pcx|tgw|vpce|vgw|cgw|dopt|pl|vol|snap|ami|i|eipalloc)"
    r"-(?:[0-9a-f]{8}|[0-9a-f]{17})"
)
_NAME_BOUNDARY = r"(?<![\w.+=,@-]){}(?![\w+=,@-]|\.\w)"


def _name_detail_notice(phase: Phase, language: str, *, detail: bool) -> str | None:
    """Say whether a phase fact includes names; None for phases without a name rule."""
    if phase.id not in _NAME_WITHHELD_PHASES:
        return None
    return engine_text("facts.names.requested" if detail else "facts.names.withheld", language)


def _withholds_names(phase: Phase, *, detail: bool) -> bool:
    return phase.id in _NAME_WITHHELD_PHASES and not detail


# Resource types whose ARN may end in a version, revision or alias (function:name:2, family:3).
_VERSIONED_RESOURCES = frozenset({"function", "task-definition", "job-definition"})


def _collect_fact_names(value: object, names: set[str]) -> None:
    if isinstance(value, Mapping):
        if value.get("Key") == "Name" and isinstance(value.get("Value"), str):
            names.add(value["Value"])
        for key, child in value.items():
            if key in _NAME_MAP_FIELDS and isinstance(child, Mapping):
                names.update(entry for entry in child if isinstance(entry, str))
            if key in _NAME_LIST_FIELDS and isinstance(child, (list, tuple)):
                names.update(entry for entry in child if isinstance(entry, str))
            if key in _NAME_FIELDS and isinstance(child, str):
                names.add(child)
            _collect_fact_names(child, names)
    elif isinstance(value, (list, tuple)):
        for child in value:
            _collect_fact_names(child, names)
    elif isinstance(value, str):
        for arn in _CUSTOMER_ARN.finditer(value):
            # Each token after the resource type is a name, including session names. A resource
            # without a type (an SNS topic, a bucket) is its own name, except the account root.
            names.update(
                token
                for token in _arn_name_tokens(arn[0].split(":", 5)[5])
                if not _RESOURCE_ID.fullmatch(token)
            )


def _arn_name_tokens(resource: str) -> list[str]:
    """Name tokens of an ARN resource part; a trailing version is not a name."""
    tokens = [token for token in re.split(r"[/:]", resource) if token]
    if len(tokens) > 2 and tokens[0] in _VERSIONED_RESOURCES and tokens[-1].isdigit():
        tokens = tokens[:-1]
    return tokens[1:] if len(tokens) > 1 else [t for t in tokens if t != "root"]


def _replace_names(text: str, placeholders: Mapping[str, str], pattern) -> str:
    return pattern.sub(lambda match: placeholders[match.group(0)], text) if pattern else text


def _withhold_fact_text(text: str, placeholders: Mapping[str, str], pattern) -> str:
    parts: list[str] = []
    end = 0
    for arn in _WITHHELD_ARN.finditer(text):
        parts.append(_replace_names(text[end : arn.start()], placeholders, pattern))
        # AWS-managed policy names are public; a customer ARN is removed with its name.
        parts.append(arn[0] if arn.group("public") else "[ARN withheld]")
        end = arn.end()
    parts.append(_replace_names(text[end:], placeholders, pattern))
    return "".join(parts)


def _withhold_fact_value(value: object, placeholders: Mapping[str, str], pattern) -> object:
    if isinstance(value, Mapping):
        return {
            (_withhold_fact_text(key, placeholders, pattern) if isinstance(key, str) else key): (
                _withhold_fact_value(child, placeholders, pattern)
            )
            for key, child in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_withhold_fact_value(child, placeholders, pattern) for child in value]
    if isinstance(value, str):
        return _withhold_fact_text(value, placeholders, pattern)
    return value


_Withheld = TypeVar("_Withheld")


def _name_placeholders(
    names: Collection[str], start: int = 0
) -> tuple[dict[str, str], re.Pattern | None]:
    placeholders = {name: f"[name {index}]" for index, name in enumerate(sorted(names), start + 1)}
    if not placeholders:
        return placeholders, None
    pattern = re.compile(
        "|".join(
            _NAME_BOUNDARY.format(re.escape(name))
            for name in sorted(placeholders, key=len, reverse=True)
        )
    )
    return placeholders, pattern


def _withhold_names(fact: _Withheld, extra: Collection[str] = ()) -> _Withheld:
    """Replace identity and resource names in a saved fact with stable [name N] placeholders.

    Names come from the fact itself and from `extra`, the names in saved identity evidence
    (see _saved_identity_names), so a name the key registry misses is still withheld wherever
    the same name appears. ARNs of customer accounts are removed entirely.
    """
    names: set[str] = set(extra)
    _collect_fact_names(fact, names)
    names.discard("")
    placeholders, pattern = _name_placeholders(names)
    return _withhold_fact_value(fact, placeholders, pattern)  # type: ignore[return-value]


_PROTECTED_TEXT = re.compile(r"\[\[(?:evidence|file):[^\]\n]+\]\]|\[name \d+\]|\[ARN withheld\]")


def _withhold_text_block(text: str, names: Collection[str] = (), *, start: int = 0) -> str:
    """Withhold names and customer ARNs in plain text such as raw evidence or error messages.

    Citations and placeholders already in the text are kept. Placeholder numbers start after
    `start`, so text that already has placeholders does not reuse one for another name.
    """
    placeholders, pattern = _name_placeholders({name for name in names if name}, start)
    parts: list[str] = []
    end = 0
    for match in _PROTECTED_TEXT.finditer(text):
        parts.append(_withhold_fact_text(text[end : match.start()], placeholders, pattern))
        parts.append(match[0])
        end = match.end()
    parts.append(_withhold_fact_text(text[end:], placeholders, pattern))
    return "".join(parts)


def _withhold_summary_inputs(
    fact: dict, entries: Mapping[str, EvidenceEntry], extra: Collection[str]
) -> tuple[dict, dict[str, EvidenceEntry], dict[str, str]]:
    """Withhold a fact and the entries its summary reads with one set of placeholders.

    The summary takes identity keys from the saved entries and from the fact rows. Scrubbing
    them with different placeholders would list one identity twice, once per form.
    """
    # The same name set as _withhold_names: the fact's names and the saved identity names.
    # Entry data is not scanned, so AWS-managed policy names stay visible.
    names: set[str] = set(extra)
    _collect_fact_names(fact, names)
    names.discard("")
    placeholders, pattern = _name_placeholders(names)
    withheld = {
        key: entry.model_copy(
            update={"data": _withhold_fact_value(entry.data, placeholders, pattern)}
        )
        for key, entry in entries.items()
    }
    return _withhold_fact_value(fact, placeholders, pattern), withheld, placeholders  # type: ignore[return-value]


def _phase_evidence_keys(phase_id: str) -> frozenset[str]:
    return frozenset(
        reference.key for item in get_phase(phase_id).items for reference in item.evidence
    )


def _saved_phase_names(view, phase_id: str) -> frozenset[str]:
    """Every name in the saved evidence of one name-withholding phase in the current view."""
    if view is None:
        return frozenset()
    keys = _phase_evidence_keys(phase_id)
    names: set[str] = set()
    for (key, _region), (entry, _snapshot) in view.items():
        if key in keys:
            _collect_fact_names(entry.data, names)
    return frozenset(names - {""})


def _text_names(text: str) -> set[str]:
    """Names visible in raw text (a read of one artefact or key), for the same withholding."""
    names = {match.group(1) for match in _NAME_TEXT_FIELD.finditer(text)}
    names.update(match.group(1) for match in _NAME_TAG_TEXT.finditer(text))
    _collect_fact_names(text, names)
    return names


def _key_name_phase(key: str) -> Phase | None:
    """The name-withholding phase that holds this key's evidence; phase 4 identities come first."""
    for phase_id in sorted(_NAME_WITHHELD_PHASES, key=lambda name: (name != "phase-4", name)):
        if key in _phase_evidence_keys(phase_id):
            return get_phase(phase_id)
    return None


def _active_name_phase(project: ProjectModel) -> Phase | None:
    if project.active_phase not in _NAME_WITHHELD_PHASES:
        return None
    return get_phase(project.active_phase)


def _identity_filter_refusal(
    slug: str, root: Path, *, detail: bool, item_id: str | None = None
) -> str | None:
    """Filtering by identity name is a detail request; phase 4 has no such filter at all."""
    try:
        project = load_project(slug, base=root)
    except ProjectError:
        return None
    item_phase = _phase_facts_name_phase(project, item_id)
    if item_phase is None and project.active_phase not in _NAME_WITHHELD_PHASES:
        return None
    language = resolve_project_language(project.language)
    if detail:
        if "phase-4" not in (item_phase, project.active_phase):
            return None
        return engine_text("facts.names.identity_unsupported", language)
    return engine_text("facts.names.identity_filter", language)


def _trail_sources(directory: Path, project: ProjectModel) -> TrailDestinationSources:
    trails_key, buckets_key, kms_key = TRAIL_DESTINATION_KEYS
    scope = {"account_id": project.account_id, "partition": project.partition}
    trails, reason = current_full_regional_sources(directory, trails_key, **scope)
    if reason is not None:
        return TrailDestinationSources((), None, (), reason)
    buckets, _ = current_full_regional_sources(directory, buckets_key, global_key=True, **scope)
    keys, _ = current_full_regional_sources(directory, kms_key, **scope)
    return TrailDestinationSources(trails, next(iter(buckets), None), keys)


def _data_access_sources(directory: Path, project: ProjectModel) -> dict:
    scope = {"account_id": project.account_id, "partition": project.partition}
    sources = {}
    for key in (*DATA_ACCESS_REGIONAL_KEYS, BUCKET_POLICIES_KEY):
        captures, reason = current_full_regional_sources(
            directory, key, global_key=key == BUCKET_POLICIES_KEY, **scope
        )
        if reason is not None:
            return {"data_access_sources": sources, "data_access_scope_reason": reason}
        sources[key] = captures
    return {"data_access_sources": sources}


def _security_control_view(
    directory: Path, project: ProjectModel
) -> tuple[SnapshotView | None, frozenset[str]]:
    try:
        view = current_snapshot(directory)
    except (OSError, ValueError, RecursionError):
        # A broken destination entry can make the combined snapshot unreadable.
        # Keep independent, scope-checked IAM entries without relaxing verification.
        view = SnapshotView({})
        unverified = set()
        for key in PERMISSIONS_LIMITS_EVIDENCE_KEYS:
            captures, reason = current_full_regional_sources(
                directory,
                key,
                global_key=True,
                account_id=project.account_id,
                partition=project.partition,
            )
            if reason is not None:
                raise ValueError(reason) from None
            (capture,) = captures
            if capture.status == "unverified_source":
                unverified.add(key)
            elif capture.entry is not None and capture.snapshot is not None:
                view[key, "global"] = capture.entry, capture.snapshot
        return view, frozenset(unverified)
    if view is None:
        return None, frozenset()
    return _verified_fact_view(directory, view, PERMISSIONS_LIMITS_EVIDENCE_KEYS)


def _item_evidence_rows(
    item: Item,
    view: SnapshotView,
    unverified_sources: frozenset[str],
    trail_sources: TrailDestinationSources | None,
) -> Iterator[_FactRow]:
    keys = {reference.key for reference in item.evidence}
    if trail_sources is not None:
        # 5.9 shows scope-checked origins alongside each destination observation instead.
        keys.difference_update(TRAIL_DESTINATION_KEYS)
    if item.id == "5.10":
        # Cite resource-side evidence only through independently scope-checked origins.
        keys.difference_update((*DATA_ACCESS_REGIONAL_KEYS, BUCKET_POLICIES_KEY))
    statuses = defaultdict(list)
    for (key, region), (entry, snapshot) in sorted(view.items()):
        if key in keys:
            statuses[key].append((region, entry.status.value, snapshot))
    for key in sorted(keys):
        if key in unverified_sources:
            yield _FactRow(f"{key} | global | saved source could not be verified")
        elif not statuses[key]:
            yield _FactRow(f"{key} | not collected")
        for region, status, snapshot in statuses[key]:
            footer = _citation_footer((Origin(snapshot, key, region),))
            yield _FactRow(f"{key} | {region} | {status}", footer)


def _derived_fact_rows(
    name: str,
    fact: dict,
    view: SnapshotView,
    account_id: str,
    error: str | None,
) -> Iterator[_FactRow]:
    try:
        text, emitted = _fact_json(fact, pretty=True) if error is None else (error, frozenset())
    except (ValueError, TypeError, KeyError, IndexError) as exc:
        fact, text, emitted = {}, f"Unavailable: {exc}", frozenset()
    safe = _safe_text(text, account_id=account_id, emitted=emitted)
    # Defuse markers before measuring/splitting the output, as in evidence pages.
    wrapped = _wrapped(_FACT_SOURCE, safe, account_id=account_id, emitted=emitted)
    body = wrapped.partition("\n")[2].rpartition("\n")[0]
    label = _bounded(_safe_text(_fact_label(name), account_id=account_id), 200)
    footer = (
        _citation_footer(_fact_origins(view, {name: fact}))
        if name == IDENTITIES_FACT or name in _IAM_FACTS_WITH_REPORTED_EVIDENCE
        else ""
    )
    reserve = 512
    if name in _IAM_FACTS_WITH_REPORTED_EVIDENCE:
        # Leave room for the full footer plus the item and part headings on every page.
        reserve = max(reserve, len(footer) + 128)
    chunks = _citation_chunks(body, _EVIDENCE_PAGE_PAYLOAD - reserve, emitted, lines=True)
    start = 0
    for index, chunk in enumerate(chunks, 1):
        inline = _inline_on_page(chunk, emitted) if emitted else frozenset()
        end = start + len(chunk)
        yield _FactRow(f"Fact {label} (part {index}):\n{chunk}", footer, inline, (start, end))
        start = end


def _add_statement_index_note(fact: dict, project: ProjectModel, item_id: str) -> None:
    if fact["matching_statements"]:
        fact["statement_index_note"] = engine_text(
            "permissions.statement_index",
            resolve_project_language(project.language),
            item_id=item_id,
        )


def _compact_broad_policy(policy: dict, routes: dict, language: str) -> dict:
    """Project a saved policy and assignment routes without changing the review fact."""

    def compact(statement):
        scope = statement["action_scope"]
        if scope["field"] != "Action":
            return statement
        return {
            **statement,
            "action_scope": {
                "field": "Action",
                "wildcards": scope["wildcards"],
                # The review keeps one wildcard entry per occurrence, including duplicates.
                "explicit_action_count": len(scope["values"]) - len(scope["wildcards"]),
            },
        }

    assignees = broad_policy_assignees(policy, routes)
    projected = {
        **policy,
        **{
            effect: [compact(stmt) for stmt in policy[effect]]
            for effect in ("allows", "denies")
            if effect in policy
        },
        "assignees": assignees,
    }
    if not any(row["identity_kind"] in ("user", "role") for row in assignees):
        projected["assignee_note"] = engine_text("permissions.unassigned", language)
    return projected


def _broad_action_note(policies: Iterable[dict], project: ProjectModel) -> str:
    if any(
        statement["action_scope"].get("explicit_action_count", 0)
        for policy in policies
        for effect in ("allows", "denies")
        for statement in policy.get(effect, ())
    ):
        return engine_text(
            "permissions.broad_action_compaction", resolve_project_language(project.language)
        )
    return ""


def _compact_broad_fact(fact: dict, project: ProjectModel, routes: dict) -> dict:
    language = resolve_project_language(project.language)
    policies = [_compact_broad_policy(policy, routes, language) for policy in fact["policies"]]
    note = _broad_action_note(policies, project)
    return {**({"action_compaction_note": note} if note else {}), **fact, "policies": policies}


def _summarize_broad_item_policy(policy: dict, routes: dict, language: str) -> dict:
    if policy["kind"] != "AWS managed" or not re.match(
        r"arn:[a-z0-9-]+:iam::aws:policy/.+", policy["policy"]
    ):
        return _compact_broad_policy(policy, routes, language)

    # Keep metadata and assignees, but inspect the unprojected statements: an
    # exclusion on either axis must retain the exact values on both axes.
    summary = _compact_broad_policy(
        {key: value for key, value in policy.items() if key not in ("allows", "denies")},
        routes,
        language,
    )
    full_control, exclusions, gaps = [], [], []
    other_count = 0
    allows, denies = policy.get("allows", ()), policy.get("denies", ())
    for effect, statements in (("Allow", allows), ("Deny", denies)):
        for statement in statements:
            reference = {"statement": statement["statement"], "effect": effect}
            if "sid" in statement:
                reference["sid"] = statement["sid"]
            wildcards = {}
            for axis in ("action", "resource"):
                scope = statement[f"{axis}_scope"]
                full = [
                    pattern
                    for pattern in scope["wildcards"]
                    if pattern == "*" or (axis == "action" and pattern.endswith(":*"))
                ]
                if full:
                    wildcards[f"{axis}_wildcards"] = full
                # The review lists positive wildcard occurrences, including duplicates.
                other_count += len(scope["wildcards"]) - len(full)
            if wildcards:
                condition = (
                    {"condition": statement["condition"]} if "condition" in statement else {}
                )
                full_control.append({**reference, **condition, **wildcards})
            if any(
                statement[axis]["field"].startswith("Not")
                for axis in ("action_scope", "resource_scope")
            ):
                exclusions.append({**statement, "effect": effect})
            if diagnostics := {
                key: statement[key] for key in ("scope_gap", "condition_gap") if key in statement
            }:
                gaps.append({**reference, **diagnostics})
    return {
        **summary,
        "allow_statement_count": len(allows),
        "deny_statement_count": len(denies),
        "broad_signal_count": sum(map(broad_signal, allows)),
        "other_wildcard_count": other_count,
        "full_control_wildcards": full_control,
        "exclusion_statements": exclusions,
        "statement_gaps": gaps,
    }


def _broad_item_notes(policies: list[dict], project: ProjectModel) -> dict[str, str]:
    notes = {}
    if any("allow_statement_count" in policy for policy in policies):
        notes["aws_managed_summary_note"] = engine_text(
            "permissions.aws_managed_summary", resolve_project_language(project.language)
        )
    if note := _broad_action_note(policies, project):
        notes["action_compaction_note"] = note
    return notes


def _ecs_control_role_rows(directory: Path, project: ProjectModel):
    """Keep task role assignments separate from IAM grants and platform execution roles."""
    scope = {"account_id": project.account_id, "partition": project.partition}
    tasks, task_reason = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
    definitions, definition_reason = current_full_regional_sources(
        directory, ECS_DEFINITIONS_KEY, **scope
    )
    language = resolve_project_language(project.language)
    es = language == "es"
    label = "Roles de tarea ECS" if es else "ECS task roles"
    if task_reason or definition_reason:
        reason = task_reason or definition_reason
        return f"{label}: {'no cubiertos' if es else 'not covered'} ({reason}).", [], ""
    observations = list(
        ecs_task_records(
            tasks,
            definition_regions=definitions,
            account_id=project.account_id,
            partition=project.partition,
        )
    )
    coverage = ", ".join(
        f"{row.region}:tasks={row.status},definitions="
        f"{next((d.status for d in definitions if d.region == row.region), 'not_collected')}"
        for row in tasks
    )
    roles = [
        row
        for row in observations
        if row.get("observation") == "ecs_role" and row.get("role_type") == "task_role"
    ]
    summary = (
        f"{label}: {len(roles)} {'observaciones' if es else 'observations'}; "
        f"{coverage or ('sin regiones' if es else 'no regions')}. "
        + (
            "Solo roles de tarea; no permisos efectivos. Filtre los permisos IAM por identidad "
            "(ARN del rol) y lea los detalles ECS en páginas posteriores."
            if es
            else "Task roles only, not effective permissions. Filter IAM permissions by identity "
            "(role ARN); read ECS details on later pages."
        )
    )
    result = []
    for row in roles:
        origins = (
            Origin(source["snapshot"], source["key"], source["region"])
            for source in (row, *row.get("sources", {}).values())
            if "snapshot" in source
        )
        result.append(
            _FactRow(f"{label}: {_safe_text(json.dumps(row))}", _citation_footer(origins))
        )
    footer = _citation_footer(
        Origin(row.snapshot, row.entry.key, row.region)
        for row in (*tasks, *definitions)
        if row.snapshot and row.entry
    )
    return summary, result, footer


def _item_facts_output(
    item: Item,
    phase: Phase,
    view: SnapshotView,
    page: int,
    project: ProjectModel,
    audit_identity: dict | None,
    unverified_sources: frozenset[str],
    verified_scope_sources: frozenset[str],
    trail_sources: TrailDestinationSources | None = None,
    *,
    filters: dict[str, str | None] | None = None,
    data_access: dict | None = None,
    ecs_control: tuple[str, list[_FactRow], str] | None = None,
    withhold: bool = False,
    name_notice: str | None = None,
) -> str:
    account_id = project.account_id
    statuses = (
        list(_item_evidence_rows(item, view, unverified_sources, trail_sources))
        if filters is None
        else []
    )
    rows = list(statuses)
    names = {name for reference in item.evidence for name in reference.facts}
    if item.id == "1.1" and phase.id == "phase-1":
        rows.append(_FactRow(NO_RECORDED_IDENTITY))
    elif not names:
        rows.append(_FactRow("No derived facts declared for this item."))
    if name_notice is not None:
        rows.append(_FactRow(name_notice))
    withheld_names = _saved_phase_names(view, phase.id) if withhold else frozenset()
    for name in sorted(names):
        try:
            fact = run_fact(
                name,
                phase,
                view,
                audit_identity=audit_identity,
                account_id=account_id,
                unverified_sources=unverified_sources,
                partition=project.partition,
                verified_scope_sources=verified_scope_sources,
                trail_sources=trail_sources,
                **(data_access or {}),
            )
            error = None
        except (ValueError, TypeError, KeyError, IndexError) as exc:
            fact, error = {}, f"Unavailable: {exc}"
        summary_entries = {
            key: entry for (key, region), (entry, _) in view.items() if region == "global"
        }
        summary_filters = filters
        if withhold:
            fact, summary_entries, placeholders = _withhold_summary_inputs(
                fact, summary_entries, withheld_names
            )
            # A filter names an identity as the reader typed it; the summary keys are withheld.
            summary_filters = {
                key: placeholders.get(value, value) if isinstance(value, str) else value
                for key, value in (filters or {}).items()
            }
            if error is not None:
                error = _withhold_text_block(error, withheld_names)
        if item.id in PRIMARY_ROWS and error is None:
            if item.id in FAMILIES:
                _add_statement_index_note(fact, project, item.id)
            summary = PermissionSummary(item.id, fact, summary_entries)
            if filters is not None:
                return _filtered_permission_facts(
                    item, name, summary, view, page, project, summary_filters
                )
            if item.id == "5.3":
                language = resolve_project_language(project.language)
                policies = [
                    _summarize_broad_item_policy(policy, summary.assignees, language)
                    for policy in fact["policies"]
                ]
                fact = {**_broad_item_notes(policies, project), **fact, "policies": policies}
            _capture_fact(name, fact)
            details = _pack_item_facts(
                item, chain(statuses, _derived_fact_rows(name, fact, view, account_id, None))
            )
            ecs_summary, ecs_rows, ecs_footer = (
                ecs_control if ecs_control is not None else (None, [], "")
            )
            if ecs_rows:
                details += _pack_item_facts(item, ecs_rows)
            prefix = _permission_summary_pages(
                item,
                summary,
                name,
                view,
                statuses,
                details,
                ecs_summary=ecs_summary,
                ecs_footer=ecs_footer,
            )
            return _render_item_page(item, prefix + details, page, account_id)
        if filters is not None:
            return _wrapped(_FACT_SOURCE, "Permissions facts unavailable; filters not applied.")
        if error is None:
            _capture_fact(name, fact)
        rows.extend(_derived_fact_rows(name, fact, view, account_id, error))
    return _paginated_item_facts(item, rows, page, account_id)


def _workload_role_rows(directory: Path, phase: Phase, project: ProjectModel) -> Iterator[_FactRow]:
    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, LAMBDA_KEY, **scope)
    ec2_inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    ecs_sources, ecs_reason = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
    ecs_definitions, _ = current_full_regional_sources(directory, ECS_DEFINITIONS_KEY, **scope)
    sources = {}
    if any(
        region.status == "collected"
        for region in chain(inventory.regions, ec2_inventory.regions, ecs_sources)
    ):
        sources = {
            key: current_full_collected_global_sources(directory, key, **scope)
            for key in PERMISSIONS_LIMITS_EVIDENCE_KEYS
        }
    fact = run_fact(
        WORKLOAD_ROLES_FACT,
        phase,
        {(key, "global"): candidates[0] for key, candidates in sources.items() if candidates},
        **scope,
        linked_inventory=inventory,
        linked_ec2_inventory=ec2_inventory,
        workload_authorization=sources.get(AUTHORIZATION_KEY, ()),
        ecs_task_sources=ecs_sources,
        ecs_definition_sources=ecs_definitions,
    )
    yield _FactRow(
        f"Fact workload_roles: {fact['service_coverage']}\n"
        "EC2 profiles are not roles. Role resolution uses saved IAM evidence. "
        "One observed workload does not establish exclusive use. "
        "Sharing groups verified workload role assignments by exact role ARN. "
        "ECS counts distinct running and pending tasks, not services. States are observations, "
        "not proof of execution. ECS task execution roles do not count toward sharing or link "
        "to declared IAM context; only verified configured ECS task roles do. "
        "For each role, configured_from identifies the saved override or exact definition value. "
        "ECS not_collected is a coverage gap, including older captures without ECS evidence. "
        "Unknown coverage is not evidence of no assignments. "
        "Saved configuration and declared policy observations do not establish actual use "
        "or effective permissions. Collection times may differ. "
        "See 5.1, 5.2, 5.3 and 5.8 for full declared observations; SCP context is account-level."
    )
    if fact["reason"]:
        yield _FactRow(fact["reason"])
    elif not fact["records"]:
        yield _FactRow("No regions were confirmed in the current full snapshot.")
    if ecs_reason:
        yield _FactRow(f"ECS task inventory unavailable: {ecs_reason}")
    for record in chain(
        fact["role_groups"], fact["records"], fact["declared_context"], fact["ecs_records"]
    ):
        origins = (
            Origin(source["snapshot"], source["key"], source["region"])
            for source in (
                record,
                record.get("role_resolution", {}),
                *record.get("sources", {}).values(),
            )
            if "snapshot" in source
        )
        yield _FactRow(_safe_text(json.dumps(record)), _citation_footer(origins))


def _workload_inventory_pages(directory, item, project, page, *, region, resources, vpc):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.inventory.{key}", language, **values)

    if vpc is not None:
        return _wrapped(_FACT_SOURCE, text("filter_vpc"))
    scope = {"account_id": project.account_id, "partition": project.partition}
    ecs_sources, reason = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
    if reason:
        return _wrapped(_FACT_SOURCE, text("no_snapshot"))
    full = next(
        entry
        for entry in reversed(read_logbook(directory).entries)
        if isinstance(entry, SnapshotCollected) and entry.kind == "full"
    )
    confirmed = {source.region for source in ecs_sources if region in (None, source.region)}

    def regional_rows(key):
        if full.inventory_snapshot is None or key == TEMPLATES_KEY:
            # Older full snapshots can hold the inventory directly.
            rows, _ = current_full_regional_sources(directory, key, **scope)
            return tuple(row for row in rows if row.region in confirmed)
        linked = current_linked_inventory(directory, key, **scope)
        if linked.reason:
            return tuple(RegionalCaptureEvidence(r, "unverified_source") for r in sorted(confirmed))
        return tuple(
            RegionalCaptureEvidence(
                row.region, row.status, row.entry, linked.snapshot if row.entry else None
            )
            for row in linked.regions
            if row.region in confirmed
        )

    inventory = {key: regional_rows(key) for key in (EC2_KEY, LAMBDA_KEY, TEMPLATES_KEY)}
    snapshot_dates = {}
    for snapshot in {row.snapshot for row in inventory[LAMBDA_KEY] if row.snapshot}:
        # Age uses the date of the inventory that actually observed the function.
        with suppress(OSError, ValueError):
            manifest = SnapshotManifest.model_validate_json(
                _read_regular(directory, ("snapshots", snapshot, "manifest.json"))
            )
            snapshot_dates[snapshot] = manifest.started_at.date()
    fact = workload_inventory(
        inventory,
        tuple(row for row in ecs_sources if row.region in confirmed),
        snapshot_dates=snapshot_dates,
        **scope,
    )
    selected = set(resources) if resources is not None else None

    def matches(rows):
        return tuple(
            row
            for row in rows
            if selected is None
            or any(value and value in selected for value in (row.resource, row.alternate_id))
        )

    workloads, definitions, signals = map(matches, (fact.workloads, fact.definitions, fact.signals))
    heading = f"{item.id} | {get_item_title(item.id, language)}"

    def render(row: InventoryRow, *, coverage=False, limit=1024):
        source = row.source
        kind = text(row.kind)
        if coverage:
            body = text(
                "coverage", kind=kind, region=source.region, status=text(f"status.{row.state}")
            )
        else:
            fields = [kind, source.region]
            resource = row.resource or text("unknown_resource")
            if row.kind in WORKLOAD_TYPES:
                fields += [text(f"status.{row.state}"), resource]
            else:
                fields.append(resource)
                if row.kind == "stopped_instance":
                    fields += [
                        text(f"status.{row.state}"),
                        text("stopped_dates", event=row.event_date, observed=row.snapshot_date),
                    ]
                elif row.kind == "function_modified":
                    fields += [
                        str(row.event_date),
                        text(
                            "modified_age.one" if row.days == 1 else "modified_age",
                            days=row.days,
                            snapshot=row.snapshot_date,
                        ),
                    ]
                elif row.kind == "empty_cluster":
                    fields.append(text("observed_date", observed=row.snapshot_date))
            body = " | ".join(fields)
        body = _bounded(_safe_text(body), limit)
        token = (
            _citation_footer((Origin(source.snapshot, source.entry.key, source.region),)).strip()
            if source.snapshot and source.entry
            else ""
        )
        return (
            _FactRow(f"{body} | {token}", emitted=frozenset({token})) if token else _FactRow(body)
        )

    def counts(rows, keys):
        by_key = Counter(row.kind for row in rows)
        return ", ".join(f"{text(key)}={by_key[key]}" for key in keys)

    detail_rows = [*map(render, chain(workloads, definitions, signals))]
    detail_rows.extend(render(row, coverage=True) for row in fact.coverage)
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    by_region = Counter(row.source.region for row in workloads)
    by_state = Counter(row.state for row in workloads)
    summary = [
        _FactRow(text("summary", total=len(workloads))),
        _FactRow(text("by_type", counts=counts(workloads, WORKLOAD_TYPES))),
        _FactRow(
            text(
                "by_region",
                counts=", ".join(f"{r}={by_region[r]}" for r in sorted(confirmed)) or "—",
            )
        ),
        _FactRow(
            text(
                "by_state",
                counts=", ".join(f"{text(f'status.{s}')}={n}" for s, n in sorted(by_state.items()))
                or "—",
            )
        ),
        _FactRow(text("definitions", counts=counts(definitions, ("template", "definition")))),
        _FactRow(text("signals", counts=counts(signals, SIGNAL_TYPES))),
        _FactRow(text("filters")),
        _FactRow(text("limit")),
    ]
    preview = (*workloads[:2], *definitions[:1], *signals[:1])
    if preview:
        summary.append(_FactRow(text("preview", total=1 + len(details))))
        summary.extend(render(row, limit=320) for row in preview)
    else:
        summary.append(_FactRow(text("no_rows")))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _runtime_inventory_sources(directory, project, region):
    scope = {"account_id": project.account_id, "partition": project.partition}
    full = next(
        (
            event
            for event in reversed(read_logbook(directory).entries)
            if isinstance(event, SnapshotCollected) and event.kind == "full"
        ),
        None,
    )
    if full is None:
        return None
    inventory = {}
    for key in (LAMBDA_KEY, EC2_KEY):
        linked = (
            current_linked_inventory(directory, key, **scope) if full.inventory_snapshot else None
        )
        if linked is not None and not linked.reason:
            rows = (
                RegionalCaptureEvidence(
                    row.region, row.status, row.entry, linked.snapshot if row.entry else None
                )
                for row in linked.regions
            )
        else:
            direct, reason = current_full_regional_sources(directory, key, **scope)
            if reason:
                return None
            # Only old full captures without a link can supply direct inventory rows.
            rows = (
                direct
                if linked is None
                else (RegionalCaptureEvidence(row.region, "unverified_source") for row in direct)
            )
        inventory[key] = tuple(row for row in rows if region in (None, row.region))
    return inventory


def _runtime_inventory_pages(directory, item, project, page, *, region, runtime, vpc, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.runtime.{key}", language, **values)

    def inventory_text(key, **values):
        return engine_text(f"compute.inventory.{key}", language, **values)

    if vpc is not None or resources is not None:
        return _wrapped(_FACT_SOURCE, text("filter_other"))
    inventory = _runtime_inventory_sources(directory, project, region)
    scope = {"account_id": project.account_id, "partition": project.partition}
    if inventory is not None:
        revisions, _ = current_full_regional_sources(directory, ECS_DEFINITIONS_KEY, **scope)
        inventory[ECS_DEFINITIONS_KEY] = tuple(
            row for row in revisions if region in (None, row.region)
        )
    fact = runtime_inventory(inventory or {}, runtime=runtime, **scope)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    sources = support_sources()
    missing = text("missing")

    def citations(rows):
        origins = {
            Origin(row.snapshot, row.entry.key, row.region)
            for row in rows
            if row.snapshot and row.entry
        }
        return _citation_footer(origins).split()

    def cited(body, tokens):
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def field(value):
        return _bounded(_safe_text(value), 256) if value else missing

    def version(group):
        if group.kind == "lambda_container":
            return text("container")
        if group.kind == "ecs_image":
            return _bounded(_safe_text(group.version), 512)
        if group.kind.startswith("ec2_"):
            return f"{field(group.platform)} / {field(group.version)}"
        return field(group.version)

    def group_rows(group, *, preview=False):
        kind, identifier = text(group.kind), version(group)
        parts = [
            kind,
            identifier,
            text("ecs_count" if group.kind == "ecs_image" else "count", count=len(group.uses)),
            text("status"),
        ]
        if source := sources.get("ec2_image" if group.kind == "ec2_missing" else group.kind):
            label = source[language]
            if url := source.get("url"):
                label = f"{label} ({url})"
            parts.append(text("source", source=label))
        body = " | ".join(parts)
        tokens = citations(use.source for use in group.uses)
        if preview:
            yield cited(body, tokens[:1])
        elif len(heading) + len(body) + sum(len(token) + 3 for token in tokens) + 1 <= (
            _EVIDENCE_PAGE_PAYLOAD
        ):
            yield cited(body, tokens)
        else:
            yield cited(body, tokens[:1])
            for token in tokens[1:]:
                yield cited(text("group_evidence", kind=kind, version=identifier), [token])

    def use_row(group, use):
        if group.kind == "ecs_image":
            body = " | ".join(
                (
                    text("ecs_definition"),
                    version(group),
                    use.source.region,
                    _bounded(_safe_text(use.resource), 400),
                    text("ecs_reference", index=use.container),
                )
            )
            return cited(body, citations((use.source,)))
        workload_type = "ec2" if group.kind.startswith("ec2_") else "lambda"
        parts = [
            inventory_text(workload_type),
            version(group),
            use.source.region,
            field(use.resource),
        ]
        if workload_type == "ec2":
            parts.append(text("launch", value=field(use.launched)))
        else:
            parts.extend(
                (
                    text("package", value=field(use.package)),
                    text("architectures", value=field(", ".join(use.architectures))),
                )
            )
        return cited(" | ".join(parts), citations((use.source,)))

    detail_rows = []
    distinct = Counter(group.kind for group in fact.groups)
    # The same observed function may contribute to several groups through its layers.
    workloads = {
        id(use): ("ec2" if group.kind.startswith("ec2_") else "lambda")
        for group in fact.groups
        if group.kind != "ecs_image"
        for use in group.uses
    }
    for group in fact.groups:
        detail_rows.extend(group_rows(group))
        detail_rows.extend(use_row(group, use) for use in group.uses)
    detail_rows.extend(
        cited(
            inventory_text(
                "coverage",
                kind=text(kind) if kind == "ecs_definition" else inventory_text(kind),
                region=source.region,
                status=inventory_text(f"status.{status}"),
            ),
            citations((source,)),
        )
        for kind, status, source in fact.coverage
    )
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    counts = Counter(workloads.values())
    summary = [
        _FactRow(text("summary", total=len(workloads))),
        _FactRow(
            text(
                "workload_counts",
                counts=", ".join(
                    f"{inventory_text(kind)}={counts[kind]}" for kind in ("lambda", "ec2")
                ),
            )
        ),
        _FactRow(
            text(
                "distinct",
                counts=", ".join(f"{text(kind)}={distinct[kind]}" for kind in RUNTIME_TYPES),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("limit")),
        _FactRow(engine_text("compute.script.6.2.background", language, fallback=item.background)),
    ]
    if gaps := sum(
        kind == "ecs_definition" and status not in ("collected", "collected_empty")
        for kind, status, _ in fact.coverage
    ):
        summary.append(_FactRow(text("ecs_gap", count=gaps)))
    if fact.groups:
        summary.append(_FactRow(inventory_text("preview", total=1 + len(details))))
        first = fact.groups[0]
        summary.extend(group_rows(first, preview=True))
        summary.append(use_row(first, first.uses[0]))
    elif inventory is None:
        summary.append(_FactRow(text("no_snapshot")))
    else:
        summary.append(_FactRow(inventory_text("no_rows")))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _workload_role_sharing_pages(directory, item, project, page, *, region, role, vpc):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.roles.{key}", language, **values)

    def inventory_text(key, **values):
        return engine_text(f"compute.inventory.{key}", language, **values)

    if vpc is not None:
        return _wrapped(_FACT_SOURCE, text("filter_other"))
    # Use the same verified origins as 5.7, without its declared policy context.
    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, LAMBDA_KEY, **scope)
    ec2_inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    ecs_sources, ecs_reason = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
    ecs_definitions, _ = current_full_regional_sources(directory, ECS_DEFINITIONS_KEY, **scope)
    authorization = (
        current_full_collected_global_sources(directory, AUTHORIZATION_KEY, **scope)
        if any(row.status == "collected" for row in ec2_inventory.regions)
        else ()
    )
    base = workload_roles(
        inventory,
        ec2_inventory=ec2_inventory,
        authorization=authorization,
        ecs_task_sources=ecs_sources,
        ecs_definition_sources=ecs_definitions,
        **scope,
    )
    fact = workload_role_sharing(base, ec2_inventory, region=region, role=role)
    heading = f"{item.id} | {get_item_title(item.id, language)}"

    def cited(body, *records):
        origins = (
            Origin(source["snapshot"], source["key"], source["region"])
            for record in records
            for source in (
                record,
                record.get("role_resolution", {}),
                *record.get("sources", {}).values(),
            )
            if "snapshot" in source
        )
        tokens = _citation_footer(origins).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def group_row(group):
        if group.shared:
            status = text("shared")
        elif all(use.sharing_eligible for use in group.uses):
            status = text("single")
        else:
            status = text("sharing_unverified")
        return cited(
            f"{text('role')} | {group.role} | {status}",
            *(use.observation for use in group.witnesses),
        )

    def use_row(use):
        row = use.observation
        parts = [
            inventory_text(use.kind),
            row["region"],
            inventory_text(f"status.{use.state}"),
            use.resource,
        ]
        if use.role is None:
            status = row.get("assignment") or row["status"]
            parts.append(f"{text(f'status.{status}')} ({status})")
            if use.kind == "task":
                parts.append(
                    text(
                        "task_limit",
                        override=row["override_status"],
                        definition=row["definition_status"],
                    )
                )
        else:
            parts.append(use.role)
            if not use.sharing_eligible:
                parts.append(text("sharing_unverified"))
        return cited(" | ".join(parts), row)

    detail_rows = []
    for group in fact.groups:
        detail_rows.append(group_row(group))
        detail_rows.extend(map(use_row, group.uses))
    detail_rows.extend(map(use_row, fact.unassigned))
    detail_rows.extend(
        cited(
            inventory_text(
                "coverage",
                kind=inventory_text(kind),
                region=row["region"],
                status=inventory_text(f"status.{row['status']}"),
            ),
            row,
        )
        for kind, row in fact.coverage
    )
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []

    def count(label, number):
        return text(f"{label}.one" if number == 1 else label, count=number)

    summary = [
        _FactRow(
            text(
                "summary",
                workloads=count("workloads", sum(len(group.uses) for group in fact.groups)),
                roles=count("distinct", len(fact.groups)),
                shared=count("shared_count", sum(group.shared for group in fact.groups)),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(engine_text("compute.script.6.3.background", language, fallback=item.background)),
        _FactRow(text("limit")),
    ]
    reasons = {
        "No current full snapshot.": "no_snapshot",
        "Current full snapshot scope could not be verified.": "unverified_snapshot",
        "No inventory is linked to the current full snapshot.": "no_link",
        "Linked inventory could not be verified.": "unverified_inventory",
    }
    if base["reason"]:
        summary.append(_FactRow(text(reasons[base["reason"]])))
    if ecs_reason and ecs_reason != base["reason"]:
        summary.append(_FactRow(text("ecs_unavailable", reason=text(reasons[ecs_reason]))))
    if details:
        summary.append(_FactRow(inventory_text("preview", total=1 + len(details))))
        summary.extend(detail_rows[:2])
    else:
        summary.append(_FactRow(inventory_text("no_rows")))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _workload_code_change_review(directory, project, *, region=None, identity=None, resources=None):
    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, LAMBDA_KEY, **scope)
    ec2_inventory = current_linked_inventory(directory, EC2_KEY, **scope)

    def sources(key, *, is_global=False):
        return current_full_regional_sources(directory, key, global_key=is_global, **scope)

    ecs_sources, reason = sources(ECS_TASKS_KEY)
    ecs_definitions, _ = sources(ECS_DEFINITIONS_KEY)
    auth = (
        current_full_collected_global_sources(directory, AUTHORIZATION_KEY, **scope)
        if any(row.status == "collected" for row in ec2_inventory.regions)
        else ()
    )
    assignments = workload_roles(
        inventory,
        ec2_inventory=ec2_inventory,
        authorization=auth,
        ecs_task_sources=ecs_sources,
        ecs_definition_sources=ecs_definitions,
        **scope,
    )
    iam = {}
    for key in CHANGE_IAM_KEYS:
        captures, _ = sources(key, is_global=True)
        if not captures:
            continue
        selected = captures[0]
        if selected.status == "not_collected" and (
            attempts := current_full_collected_global_sources(directory, key, **scope)
        ):
            # This also handles a key saved for the first time in a scoped complement.
            entry, snapshot = attempts[0]
            selected = RegionalCaptureEvidence("global", "collected", entry, snapshot)
        iam[key] = selected
    repositories, _ = sources(REPOS)
    repo_policies, _ = sources(REPO_POLICIES)
    result = workload_code_changes(
        assignments,
        inventory,
        ec2_inventory,
        iam,
        repositories,
        {row.region: row for row in repo_policies},
        **scope,
        region=region,
        identity=identity,
        resources=resources,
    )
    return result, iam, assignments["reason"] or reason


def _workload_code_change_pages(directory, item, project, page, *, region, identity, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.change.{key}", language, **values)

    def inventory_text(key, **values):
        return engine_text(f"compute.inventory.{key}", language, **values)

    def kind_label(kind):
        return text("repository") if kind == "ecr" else inventory_text(kind)

    result, _, snapshot_reason = _workload_code_change_review(
        directory, project, region=region, identity=identity, resources=resources
    )
    heading = f"{item.id} | {get_item_title(item.id, language)}"

    def cited(body, records):
        origins = (
            Origin(source["snapshot"], source["key"], source["region"])
            for record in records
            for source in (
                record,
                record.get("role_resolution", {}),
                *record.get("sources", {}).values(),
            )
            if "snapshot" in source
        )
        tokens = _citation_footer(origins).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def describe(limit):
        reason = limit.reason
        if reason and language == "es":
            for original, localized in (
                (
                    "resource selector is an incomplete ARN",
                    "el selector de recursos es un ARN incompleto",
                ),
                (
                    "resource selector uses an unresolved policy variable",
                    "el selector de recursos usa una variable de política sin resolver",
                ),
                (
                    "request condition context is not established",
                    "no se ha determinado el contexto de la condición de solicitud",
                ),
                ("Allow statement could apply:", "Una declaración Allow podría aplicarse:"),
                ("Deny statement could apply:", "Una declaración Deny podría aplicarse:"),
            ):
                reason = reason.replace(original, localized)
        return ": ".join(
            part for part in (limit.action, text(f"limit.{limit.kind}"), reason) if part
        )

    detail_rows, observed = [], []
    counts = Counter()
    for row in result.rows:
        workload = row.workload
        fields = [row.identity, kind_label(workload.kind), workload.region, workload.name]
        if row.allowed:
            actions = []
            for action, target, required in row.allowed:
                name = action if target in workload.identifiers else f"{action} ({target})"
                actions.append(f"{name} — {text('passed' if required else 'not_required')}")
            grant = cited(" | ".join([text("observed"), *fields, "; ".join(actions)]), row.sources)
            detail_rows.append(grant)
            observed.append(grant)
            counts[workload.kind] += len({action for action, _, _ in row.allowed})
        for limit in dict.fromkeys(row.limits):
            label = (
                "restricted" if limit.kind.endswith(("_restricted", "_denied")) else "unresolved"
            )
            detail_rows.append(
                cited(" | ".join([text(label), *fields, describe(limit)]), row.sources)
            )
    for kind, selected_region, status, evidence in result.coverage:
        label = f"limit.{status}"
        if status not in {
            "layer_scope",
            "target_unverified",
            "repository_policy",
            "definition_unverified",
        }:
            translated = inventory_text(f"status.{status}")
        else:
            translated = text(label)
        detail_rows.append(
            cited(
                inventory_text(
                    "coverage", kind=kind_label(kind), region=selected_region, status=translated
                ),
                evidence,
            )
        )
    detail = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    summary = [
        _FactRow(
            text(
                "summary",
                identities=len({row.identity for row in result.rows if row.allowed}),
                workloads=result.workloads,
            )
        ),
        _FactRow(
            text(
                "groups",
                counts=", ".join(f"{kind_label(kind)}={counts[kind]}" for kind in action_groups()),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("scope")),
        _FactRow(text("evaluator_limits")),
    ]
    snapshot_reasons = {
        "No current full snapshot.": "no_snapshot",
        "Current full snapshot scope could not be verified.": "unverified_snapshot",
        "No inventory is linked to the current full snapshot.": "no_link",
        "Linked inventory could not be verified.": "unverified_inventory",
    }
    if snapshot_reason:
        summary.append(
            _FactRow(engine_text(f"compute.roles.{snapshot_reasons[snapshot_reason]}", language))
        )
    if result.limits:
        labels = dict.fromkeys(
            text("boundary")
            if kind.startswith("boundary_")
            else text("scp")
            if kind.startswith("scp_")
            else text(f"limit.{kind}")
            for kind in sorted(result.limits)
        )
        summary.append(cited(text("limits_found", limits="; ".join(labels)), result.iam_sources))
    if result.coverage:
        summary.append(_FactRow(text("coverage_gaps", total=len(result.coverage))))
    if detail:
        summary.append(_FactRow(inventory_text("preview", total=1 + len(detail))))
        # The detail includes every row, including the preview. Keep page one small.
        first = (observed or detail_rows)[0]
        if len(first.body) <= 850:
            summary.append(first)
    else:
        summary.append(_FactRow(inventory_text("no_rows")))
    return _render_item_page(
        item, [summary, *detail], page, project.account_id, heading=heading, language=language
    )


def _instance_access_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)
    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    managed, reason = current_full_regional_sources(directory, MANAGED, **scope)
    pairs, _ = current_full_regional_sources(directory, KEY_PAIRS, **scope)
    regions = project.regions if reason else tuple(source.region for source in managed)
    result = instance_access(
        inventory,
        managed,
        pairs,
        regions=tuple(name for name in regions if region is None or name == region),
        resources=None if resources is None else frozenset(resources),
    )

    def text(key, /, **values):
        return engine_text(f"compute.access.{key}", language, **values)

    def cited(body, *origins):
        tokens = _citation_footer(origin for origin in origins if origin is not None).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    instances = []
    for row in result.instances:
        instances.append(
            cited(
                text(
                    "instance",
                    region=row.origins[0].region,
                    resource=row.resource,
                    indicator=text(row.indicator),
                    ssm=text(
                        "listed"
                        if row.ssm is True
                        else "not_listed"
                        if row.ssm is False
                        else "unknown"
                    ),
                    ping=text(row.ping or ("unknown" if row.ssm is not False else "not_listed")),
                    key=row.key.replace("|", "\\u2223")
                    if row.key
                    else text("none" if row.key_known else "unknown"),
                ),
                *row.origins,
            )
        )
    keys = []
    for row in result.keys:
        age = text("unknown") if row.days is None else text("age", days=row.days)
        if row.old:
            age += f" ({text('old')})"
        keys.append(
            cited(
                text(
                    "key_pair",
                    region=row.origins[0].region,
                    name=row.name.replace("|", "\\u2223"),
                    created=row.created.isoformat() if row.created else text("unknown"),
                    age=age,
                    usage=text(
                        "referenced"
                        if row.referenced is True
                        else "unreferenced"
                        if row.referenced is False
                        else "usage_unknown"
                    ),
                ),
                *row.origins,
            )
        )
    limit_groups = defaultdict(list)
    for limit in result.limits:
        suffix = (
            engine_text(f"compute.inventory.status.{limit.status}", language)
            if limit.status
            else None
        )
        fields = [text(limit.kind), limit.region]
        if suffix:
            fields.append(suffix)
        limit_groups[limit.kind].append(cited(" | ".join(fields), limit.origin))
    detail = [*instances, *keys]
    if resources is None:
        for origin in result.empty_instances:
            detail.append(cited(f"{text('no_instances')} | {origin.region}", origin))
        for origin in result.empty_keys:
            detail.append(cited(f"{text('no_keys')} | {origin.region}", origin))
    detail.extend(chain.from_iterable(limit_groups.values()))
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(item, detail, heading=heading) if detail else []
    counts = Counter(row.indicator for row in result.instances)
    types = ("ssm_only", "key_only", "both", "neither", "unknown")
    breakdown = "; ".join(f"{text(kind)}: {counts[kind]}" for kind in types if counts[kind])
    summary = [
        _FactRow(
            text(
                "summary",
                instances=len(instances),
                keys=len(keys),
                old=sum(row.old for row in result.keys),
            )
        ),
        *([_FactRow(text("breakdown", counts=breakdown))] if breakdown else []),
        _FactRow(text("filters")),
        _FactRow(text("limits", days=OLD_KEY_DAYS)),
    ]
    if reason or not regions:
        summary.append(_FactRow(text("no_scope")))
    if limit_groups:
        summary.append(_FactRow(text("incomplete")))
    for kind, group in limit_groups.items():
        summary.append(group[0] if len(group) == 1 else _FactRow(f"{text(kind)} ({len(group)})"))
    if result.not_applicable and region is None and resources is None:
        proposal = cited(text("not_applicable"), *result.empty_instances)
        if len(proposal.body) > 1050:
            proposal = cited(text("not_applicable"), result.empty_instances[0])
        summary.append(proposal)
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
    else:
        summary.append(_FactRow(engine_text("compute.inventory.no_rows", language)))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _instance_metadata_sources(directory, project, *, region=None, resources=None):
    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    templates, reason = current_full_regional_sources(directory, TEMPLATES_KEY, **scope)
    regions = project.regions if reason else tuple(source.region for source in templates)
    return instance_metadata(
        inventory,
        templates,
        regions=tuple(name for name in regions if region is None or name == region),
        resources=None if resources is None else frozenset(resources),
    ), not regions


def _instance_metadata_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.metadata.{key}", language, **values)

    def cited(body, *origins):
        tokens = _citation_footer(origin for origin in origins if origin is not None).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def render(row):
        fields = [
            text("instance" if row.version is None else "future"),
            row.origin.region,
            row.resource,
        ]
        if row.version is not None:
            roles = ", ".join(text(role) for role in row.roles)
            fields += [row.template_name, text("version", number=row.version, roles=roles)]
        fields += [
            text("tokens", value=text(row.tokens or "unknown")),
            text("endpoint", value=text(row.endpoint or "unknown")),
            text(
                "hop_limit", value=row.hop_limit if row.hop_limit is not None else text("unknown")
            ),
        ]
        return cited(" | ".join(fields), row.origin)

    result, no_scope = _instance_metadata_sources(
        directory, project, region=region, resources=resources
    )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    instances = [render(row) for row in result.instances]
    versions = [render(row) for row in result.versions]
    limit_groups = defaultdict(list)
    for limit in result.limits:
        fields = [text(limit.kind), limit.region]
        if limit.status:
            fields.append(engine_text(f"compute.inventory.status.{limit.status}", language))
        limit_groups[limit.kind].append(cited(" | ".join(fields), limit.origin))
    applicable_proposal = result.not_applicable and region is None and resources is None
    empty_rows = (
        [
            cited(f"{text('no_instances')} | {origin.region}", origin)
            for origin in result.empty_regions
        ]
        if resources is None
        else []
    )
    detail = [*instances, *versions, *empty_rows, *chain.from_iterable(limit_groups.values())]
    details = _pack_item_facts(item, detail, heading=heading) if detail else []
    summary = [
        _FactRow(text("summary", instances=len(instances), versions=len(versions))),
        _FactRow(text("filters")),
        _FactRow(engine_text("compute.script.6.5.background", language, fallback=item.background)),
    ]
    if no_scope:
        summary.append(_FactRow(text("no_scope")))
    for kind, group in limit_groups.items():
        summary.append(group[0] if len(group) == 1 else _FactRow(f"{text(kind)} ({len(group)})"))
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
    else:
        summary.append(_FactRow(engine_text("compute.inventory.no_rows", language)))
    if applicable_proposal:
        # If all citations do not fit on page one, each empty region is still cited in detail.
        proposal = cited(text("not_applicable"), *result.empty_regions)
        if len(proposal.body) > 1600:
            proposal = cited(text("not_applicable"), result.empty_regions[0])
        summary.append(proposal)
    summary.extend(rows[0] for rows in (instances, versions) if rows and len(rows[0].body) <= 650)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_older_instance_metadata(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    category = "older_metadata_version_allowed"
    expected = captures(read_logbook(directory))
    result, _ = _instance_metadata_sources(directory, project)
    affected = [row for row in (*result.instances, *result.versions) if row.propose_finding]
    if not affected:
        return
    language = resolve_project_language(project.language)
    resources = ", ".join(
        f"{row.origin.region}: {row.resource}" + (f" v{row.version}" if row.version else "")
        for row in affected
    )
    origins = tuple(dict.fromkeys(row.origin for row in affected))

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-6"
            and entry.category == category
            for entry in view.entries
        ):
            raise SkipProposal

    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": category,
                "phase_id": "phase-6",
                "item_id": "6.5",
                "severity": "medium",
                "title": engine_text("compute.metadata.finding_title", language),
                "description": _safe_text(
                    engine_text(
                        "compute.metadata.finding_description", language, resources=resources
                    )
                ),
                "citations": tuple(
                    SnapshotCitation(snapshot=origin.snapshot, key=origin.key, region=origin.region)
                    for origin in origins
                ),
            },
            guard=guard,
        )


def _images_and_patches_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.images.{key}", language, **values)

    def cited(body, origins):
        tokens = _citation_footer(origins).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def flag(value):
        return text("unknown" if value is None else "yes" if value else "no")

    scope = {"account_id": project.account_id, "partition": project.partition}
    inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    images, reason = current_full_regional_sources(directory, INSTANCE_IMAGES, **scope)
    repositories, _ = current_full_regional_sources(directory, IMAGE_REPOSITORIES, **scope)
    patches, _ = current_full_regional_sources(directory, PATCH_STATES, **scope)
    regions = project.regions if reason else tuple(source.region for source in images)
    selected = tuple(name for name in regions if region is None or name == region)
    images, repositories, patches, limits = images_and_patches(
        inventory,
        images,
        repositories,
        patches,
        regions=selected,
        resources=None if resources is None else frozenset(resources),
    )
    image_rows, repo_rows, patch_rows = [], [], []
    for row in images:
        fields = [text("image"), row.region, row.image_id, text("instances", count=row.instances)]
        if row.visible:
            fields += [
                text("age", days=row.age_days) if row.age_days is not None else text("unknown_age"),
                text(
                    "owner",
                    owner=" / ".join(filter(None, (row.owner_id, row.owner_alias)))
                    or text("unknown"),
                ),
                text("public", value=flag(row.public)),
                text("marketplace", value=flag(row.marketplace)),
            ]
        else:
            fields.append(text("not_visible"))
        image_rows.append(cited(" | ".join(fields), row.origins))
    for row in repositories:
        mode = text(row.tag_mode or "unknown")
        repo_rows.append(
            cited(
                " | ".join(
                    [
                        text("repository"),
                        row.region,
                        row.name,
                        text("tag_mutability", mode=mode),
                        text("scan_on_push", value=flag(row.scan_on_push)),
                    ]
                ),
                (row.origin,),
            )
        )
    for row in patches:
        counts = "; ".join(text(f"patch.{key}", count=value) for key, value in row.counts)
        patch_rows.append(
            cited(f"{text('patch')} | {row.region} | {row.instance_id} | {counts}", row.origins)
        )
    limit_groups = defaultdict(list)
    for row in limits:
        limit_groups[row.kind].append(cited(f"{text(row.kind)} | {row.region}", row.origins))
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    detail = [*image_rows, *repo_rows, *patch_rows, *chain.from_iterable(limit_groups.values())]
    details = _pack_item_facts(item, detail, heading=heading) if detail else []
    summary = [
        _FactRow(
            text("summary", images=len(images), repos=len(repositories), patches=len(patches))
        ),
        _FactRow(text("filters")),
        _FactRow(engine_text("compute.script.6.6.background", language, fallback=item.background)),
        _FactRow(text("patch_scope" if patches else "no_patch")),
    ]
    for kind, matching in limit_groups.items():
        if len(matching) == 1:
            summary.append(matching[0])
        else:
            summary.append(_FactRow(f"{text(kind)} ({text('regions', count=len(matching))})"))
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
        preview = [rows[0] for rows in (image_rows, repo_rows, patch_rows) if rows]
        summary.extend(row for row in preview[:2] if len(row.body) <= 650)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_mutable_image_tags(directory, project):
    sources, _ = current_full_regional_sources(
        directory, IMAGE_REPOSITORIES, account_id=project.account_id, partition=project.partition
    )
    repositories, _ = repository_controls(sources)
    affected = [row for row in repositories if row.propose_finding]
    if not affected:
        return
    language = resolve_project_language(project.language)
    _append_proposal(
        directory,
        "mutable_image_tags_without_scan_on_push",
        "6.6",
        "low",
        engine_text("compute.images.finding_title", language),
        _safe_text(
            engine_text(
                "compute.images.finding_description",
                language,
                repos=", ".join(f"{row.region}: {row.name}" for row in affected),
            )
        ),
        tuple(
            dict.fromkeys(
                SnapshotCitation(
                    snapshot=row.origin.snapshot, key=row.origin.key, region=row.origin.region
                )
                for row in affected
            )
        ),
        phase_id="phase-6",
    )


def _scan_coverage_sources(directory, project, *, region=None):
    scope = {"account_id": project.account_id, "partition": project.partition}
    coverage, reason = current_full_regional_sources(directory, SCAN_COVERAGE_KEY, **scope)
    accounts, _ = current_full_regional_sources(directory, INSPECTOR_STATUS_KEY, **scope)
    by_region = {row.region: row for row in accounts}
    coverage = tuple(row for row in coverage if region in (None, row.region))
    for row in coverage:
        account = by_region.get(row.region)
        if (
            row.status != "collected"
            or not row.snapshot
            or (account and account.snapshot == row.snapshot)
        ):
            continue
        # A scoped retry collects status again. Pair coverage with that exact
        # account read, not with a successful status from an earlier capture.
        source = SnapshotCitation(
            snapshot=row.snapshot, key=INSPECTOR_STATUS_KEY, region=row.region
        )
        saved = read_snapshot_entry(directory, source)
        if saved is not None:
            with suppress(OSError, ValueError):
                manifest = SnapshotManifest.model_validate_json(
                    _read_regular(directory, ("snapshots", row.snapshot, "manifest.json"))
                )
                if manifest.started_at <= saved.collected_at <= manifest.finished_at:
                    by_region[row.region] = RegionalCaptureEvidence(
                        row.region, saved.status.value, saved, row.snapshot
                    )
    return coverage, by_region, reason


def _scan_coverage_pages(directory, item, project, page, *, region, resource_type):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.scan.{key}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source and source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    coverage, accounts, reason = _scan_coverage_sources(directory, project, region=region)
    regions = tuple(
        scan_coverage(
            coverage,
            accounts,
            account_id=project.account_id,
            resource_type=resource_type,
        )
    )
    detail_rows, previews = [], []
    counts = Counter()
    gaps = 0
    for record in regions:
        name = record.source.region
        if record.gap:
            gaps += 1
            row = cited(
                text("gap", region=name, reason=text(record.gap)), record.source, record.account
            )
            detail_rows.append(row)
            previews.append(row)
            continue
        if not record.types:
            continue
        if resource_type in (None, SCAN_LAMBDA):
            detail_rows.append(
                cited(
                    text(
                        "code", region=name, state=text(f"state.{record.code_state or 'unknown'}")
                    ),
                    record.source,
                    record.account,
                )
            )
        for entry in record.types:
            counts[entry.activity] += 1
            row = cited(
                text(
                    "type",
                    region=name,
                    resource_type=entry.resource_type,
                    status=text(entry.activity),
                    configured=text(f"state.{entry.configured or 'unknown'}"),
                ),
                record.source,
                record.account,
            )
            detail_rows.append(row)
            previews.append(row)
            for group in entry.groups:
                status = text(f"scan.{group.code or 'unknown'}")
                if group.no_longer_eligible:
                    status += "; " + text("ineligible")
                detail_rows.append(
                    cited(
                        text(
                            "group",
                            region=name,
                            resource_type=entry.resource_type,
                            scan_type=group.scan_type or "—",
                            status=status,
                            reason=group.reason or "—",
                            count=group.count,
                        ),
                        record.source,
                    )
                )
    include_registry = resource_type is None or resource_type in ECR_TYPES
    if include_registry:
        registry_sources, _ = current_full_regional_sources(
            directory, REGISTRY_SCANNING, account_id=project.account_id, partition=project.partition
        )
        for source in registry_sources:
            if region not in (None, source.region):
                continue
            config = registry_scanning(source)
            if config is None:
                settings = [text("registry_unknown")]
            else:
                settings = [
                    text("registry_type", scan_type=config.scan_type, count=len(config.rules))
                ]
                settings.extend(
                    text(
                        "registry_rule",
                        rule=number,
                        frequency=rule.frequency,
                        pattern=pattern,
                    )
                    for number, rule in enumerate(config.rules, 1)
                    for pattern in rule.filters or (text("registry_unfiltered"),)
                )
            detail_rows.extend(
                cited(text("registry", region=source.region, detail=setting), source)
                for setting in settings
            )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    summary = [
        _FactRow(
            text(
                "summary",
                active=counts["active"],
                off=counts["not_scanned"] + counts["inactive"],
                unknown=counts["unverified"] + counts["conflicting"],
                gaps=gaps,
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("limits")),
    ]
    if include_registry:
        summary.append(_FactRow(text("registry_limit")))
    if regions and all(row.state == "DISABLED" for row in regions):
        summary.append(_FactRow(text("all_disabled" if region is None else "region_disabled")))
    if reason:
        summary.append(_FactRow(text("unverified_snapshot")))
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
        summary.extend(previews[:2])
    else:
        summary.append(_FactRow(text("no_rows")))
    return _render_item_page(
        item,
        [summary, *details],
        page,
        project.account_id,
        heading=heading,
        language=language,
    )


def _propose_scan_gap(directory, project):
    """Append a pending engine finding once, guarded by its saved capture origins."""

    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    coverage, accounts, reason = _scan_coverage_sources(directory, project)
    if reason or not coverage:
        return
    inventory = _runtime_inventory_sources(directory, project, None)
    if not inventory:
        return
    language = resolve_project_language(project.language)
    scope = {"account_id": project.account_id, "partition": project.partition}
    rows = tuple(
        scan_gaps(
            scan_coverage(coverage, accounts, account_id=project.account_id), inventory, **scope
        )
    )
    if not rows:
        return
    citations = tuple(
        dict.fromkeys(
            SnapshotCitation(snapshot=source.snapshot, key=source.entry.key, region=source.region)
            for row in rows
            for source in row.sources
        )
    )

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-6"
            and entry.category == SCAN_GAP_CATEGORY
            for entry in view.entries
        ):
            raise SkipProposal

    description = "\n".join(
        engine_text(
            "compute.scan.finding_row",
            language,
            region=row.region,
            resource_type=row.resource_type,
            count=row.count,
        )
        for row in rows
    )
    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": SCAN_GAP_CATEGORY,
                "phase_id": "phase-6",
                "item_id": "6.7",
                "severity": "medium",
                "title": engine_text("compute.scan.finding_title", language),
                "description": description,
                "citations": citations,
            },
            guard=guard,
        )


def _vulnerability_sources(directory: Path, project: ProjectModel, *, region=None):
    """Findings sources plus the coverage sources the 6.7 fact uses."""
    scope = {"account_id": project.account_id, "partition": project.partition}
    findings, reason = current_full_regional_sources(directory, VULNERABILITIES_KEY, **scope)
    coverage, accounts, _ = _scan_coverage_sources(directory, project, region=region)
    return findings, coverage, accounts, reason


def _vulnerability_exposure(directory, project, findings, *, region=None):
    scope = exposure_scope(findings, region=region)
    needed = defaultdict(set)
    for where, resource_type in scope:
        for key in EXPOSURE_SOURCE_KEYS[resource_type]:
            needed[key].add(where)
    identity = {"account_id": project.account_id, "partition": project.partition}
    view = {}
    for key, regions in needed.items():
        captures, _ = current_full_regional_sources(directory, key, **identity)
        for row in captures:
            if row.region in regions and row.entry is not None and row.snapshot:
                view[key, row.region] = (row.entry, row.snapshot)
        if key in EXPOSURE_INVENTORY_KEYS:
            absent = {row.region for row in captures if row.status == "not_collected"} & regions
            if absent:
                inventory = current_linked_inventory(directory, key, **identity)
                for row in inventory.regions:
                    if row.region in absent and row.entry is not None and inventory.snapshot:
                        view[key, row.region] = (row.entry, inventory.snapshot)
    return internet_exposure(view, scope, **identity)


def _known_vulnerabilities_pages(
    directory: Path,
    item: Item,
    project: ProjectModel,
    page: int,
    *,
    region=None,
    severity=None,
    resource_type=None,
    exposure=None,
):
    """Open findings ranked by internet exposure and severity; gaps are limits, never clean.

    Internet exposure is derived at read time from the saved phase 2 evidence; unknown is
    the safe default and never means "not exposed".
    """
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.vulns.{key}", language, **values)

    def cited(body, *sources, origins=()):
        tokens = _citation_footer(
            chain(
                (
                    Origin(source.snapshot, source.entry.key, source.region)
                    for source in sources
                    if source and source.snapshot and source.entry
                ),
                origins,
            )
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    findings, coverage, accounts, reason = _vulnerability_sources(directory, project, region=region)
    exposure_map = _vulnerability_exposure(directory, project, findings, region=region)
    records = tuple(
        known_vulnerabilities(
            findings,
            coverage,
            accounts,
            account_id=project.account_id,
            region=region,
            exposure=exposure_map,
        )
    )
    counts = Counter()
    exposed = 0
    detail_rows = []
    limited_regions = set()
    limit_kinds = Counter()
    for record in records:
        for limit in record.limits:
            limited_regions.add(limit.region)
            limit_kinds[limit.reason] += 1
            detail_rows.append(
                cited(
                    text("limitation", region=limit.region, reason=text(f"reason.{limit.reason}")),
                    *limit.sources,
                )
            )
    rows = sorted(chain.from_iterable(record.rows for record in records), key=vulnerability_order)
    for row in rows:
        counts[row.severity] += 1
        exposed += row.exposure == EXPOSED_VULNERABILITY
        if severity is not None and row.severity != severity:
            continue
        if resource_type is not None and row.resource_type != resource_type:
            continue
        if exposure is not None and row.exposure != exposure:
            continue
        if row.package and row.vulnerability_id:
            detail = f"{row.package} ({row.vulnerability_id})"
        else:
            detail = row.package or row.vulnerability_id or "—"
        line = cited(
            text(
                "row",
                region=row.region,
                severity=text(f"severity.{row.severity}"),
                exposure=text(f"exposure.{row.exposure}"),
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                detail=detail,
            ),
            row.source,
            origins=(Origin(*ref) for ref in row.exposure_refs),
        )
        detail_rows.append(line)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    summary = []
    if limited_regions:
        count = len(limited_regions)
        key = "limits_summary_one" if count == 1 else "limits_summary_many"
        summary.append(_FactRow(text(key, count=count)))
        kinds = " / ".join(
            f"{count} × {text(f'reason.{kind}')}" for kind, count in sorted(limit_kinds.items())
        )
        breakdown = text("limits_by_kind", kinds=kinds)
        if len(breakdown) <= 160:  # Keep the breakdown short; the cited preview follows.
            summary.append(_FactRow(breakdown))
    summary += [
        _FactRow(
            text(
                "summary",
                counts=", ".join(
                    f"{text(f'severity.{name}')}={counts[name]}" for name in VULNERABILITY_RANK
                ),
            )
        ),
        _FactRow(text("exposed_count", count=exposed)),
        _FactRow(text("filters")),
        _FactRow(text("limit")),
    ]
    if reason:
        summary.append(_FactRow(text("unverified_snapshot")))
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
        for preview in detail_rows[:2]:
            if sum(len(line.body) + 1 for line in (*summary, preview)) > _EVIDENCE_PAGE_PAYLOAD:
                break
            summary.append(preview)
    elif not rows and not limited_regions and not reason:
        summary.append(_FactRow(text("none")))
    else:
        summary.append(_FactRow(text("no_rows")))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_open_vulnerabilities(directory, project) -> None:
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    findings, coverage, accounts, reason = _vulnerability_sources(directory, project)
    if reason or not findings:
        return
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.vulns.{key}", language, **values)

    exposure_map = _vulnerability_exposure(directory, project, findings)
    rows = sorted(
        (
            row
            for record in known_vulnerabilities(
                findings,
                coverage,
                accounts,
                account_id=project.account_id,
                exposure=exposure_map,
            )
            for row in record.rows
            if row.severity in ("CRITICAL", "HIGH")
        ),
        key=vulnerability_order,
    )
    if not rows:
        return
    citations = tuple(
        dict.fromkeys(
            SnapshotCitation(snapshot=name, key=key, region=region)
            for row in rows
            for name, key, region in (
                (row.source.snapshot, row.source.entry.key, row.source.region),
                *row.exposure_refs,
            )
        )
    )

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-6"
            and entry.category == VULNERABILITIES_CATEGORY
            for entry in view.entries
        ):
            raise SkipProposal

    description = (
        "\n".join(
            text(
                "finding_row",
                region=row.region,
                severity=text(f"severity.{row.severity}"),
                exposure=text(f"exposure.{row.exposure}"),
                resource_type=row.resource_type,
                resource_id=row.resource_id,
                detail=row.package or row.vulnerability_id or "—",
            )
            for row in rows
        )
        + "\n"
        + text("exposure_basis")
    )
    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": VULNERABILITIES_CATEGORY,
                "phase_id": "phase-6",
                "item_id": "6.8",
                "severity": "high",
                "title": text("finding_title"),
                "description": description,
                "citations": citations,
            },
            guard=guard,
        )


def _container_review(directory, project, *, region=None, resources=None):
    scope = {"account_id": project.account_id, "partition": project.partition}
    groups, verified = [], True
    for key in (ECS_TASKS_KEY, ECS_DEFINITIONS_KEY, EKS_CLUSTERS_KEY):
        rows, reason = current_full_regional_sources(directory, key, **scope)
        verified &= reason is None
        groups.append(tuple(row for row in rows if region in (None, row.region)))
    return containers(*groups, **scope, resources=resources), verified


def _container_flags(row, text):
    flags = [text(mode) for mode in row.host_modes]
    if row.privileged:
        flags.insert(0, text("privileged", count=len(row.privileged)))
    if not row.complete:
        flags.append(text("unknown"))
    return "; ".join(flags) if flags else text("none")


def _container_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.containers.{key}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def status_text(status):
        return engine_text(f"compute.inventory.status.{status}", language)

    fact, verified = _container_review(directory, project, region=region, resources=resources)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    revisions = sorted(fact.definitions, key=lambda row: (not row.flagged, row.arn))
    definitions = []
    detail_rows, cluster_rows = [], []
    for row in revisions:
        identity = {"region": row.source.region, "arn": row.arn}
        rendered = cited(
            text("definition", **identity, flags=_container_flags(row, text)), row.source
        )
        definitions.append(rendered)
        detail_rows.append(rendered)
        detail_rows.extend(
            cited(
                text(
                    "container",
                    **identity,
                    index=i,
                    image=_bounded(_safe_text(row.containers[i - 1].image), 512) or "—",
                ),
                row.source,
            )
            for i in row.privileged
        )
    for row in fact.clusters:
        if row.enabled is None:
            logging = text("logging_unknown")
        elif row.enabled:
            logging = text("on", types=", ".join(row.enabled))
        else:
            logging = text("off")
        cluster_rows.append(
            cited(
                text(
                    "eks",
                    region=row.source.region,
                    name=row.name,
                    version=row.version or "—",
                    logging=logging,
                ),
                row.source,
            )
        )
    detail_rows.extend(cluster_rows)
    gaps, gap_rows = Counter(), []
    for row in fact.coverage:
        status = text(f"{row.kind}.absent") if row.status == "absent" else status_text(row.status)
        rendered = cited(
            text("coverage", region=row.source.region, kind=text(row.kind), status=status),
            row.source,
        )
        detail_rows.append(rendered)
        if row.gap:
            gaps[text(row.kind), status] += 1
            gap_rows.append(rendered)
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    summary = [
        _FactRow(
            text(
                "summary",
                definitions=len(revisions),
                flagged=sum(row.flagged for row in revisions),
                clusters=len(fact.clusters),
                enabled=sum(bool(row.enabled) for row in fact.clusters),
                disabled=sum(row.enabled == () for row in fact.clusters),
                unknown=sum(row.enabled is None for row in fact.clusters),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("limits")),
    ]
    if not verified:
        summary.append(_FactRow(text("no_snapshot")))
    if gaps:
        statuses = "; ".join(
            f"{kind} — {status}={count}" for (kind, status), count in sorted(gaps.items())
        )
        summary.append(_FactRow(text("gaps", count=sum(gaps.values()), statuses=statuses)))
        summary.extend(gap_rows[:1])
    if fact.absence_sources and region is None and resources is None:
        proposal = cited(text("propose_na"), *fact.absence_sources)
        if len(proposal.body) > 1600:
            # Keep witnesses for both services on page 1. Details cite every regional listing.
            proposal = cited(text("propose_na"), fact.absence_sources[0], fact.absence_sources[-1])
        summary.append(proposal)
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
        summary.extend(definitions[:1] + cluster_rows[:1])
    if not revisions and not fact.clusters and not gaps and verified:
        summary.append(_FactRow(text("no_rows")))
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_container_finding(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    fact, verified = _container_review(directory, project)
    rows = [row for row in fact.definitions if row.flagged]
    if not verified or not rows:
        return
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.containers.{key}", language, **values)

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-6"
            and entry.category == CONTAINERS_CATEGORY
            for entry in view.entries
        ):
            raise SkipProposal

    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": CONTAINERS_CATEGORY,
                "phase_id": "phase-6",
                "item_id": "6.9",
                "severity": "high",
                "title": text("finding_title"),
                "description": "\n".join(
                    text(
                        "finding_row",
                        region=row.source.region,
                        arn=row.arn,
                        flags=_container_flags(row, text),
                    )
                    for row in rows
                ),
                "citations": tuple(
                    dict.fromkeys(
                        SnapshotCitation(
                            snapshot=row.source.snapshot,
                            key=ECS_DEFINITIONS_KEY,
                            region=row.source.region,
                        )
                        for row in rows
                    )
                ),
            },
            guard=guard,
        )


def _deployment_chain_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"compute.deployment.{key}", language, **values)

    def cited(body, source):
        body = _safe_text(body)
        if source.snapshot and source.entry:
            token = _citation_footer(
                [Origin(source.snapshot, source.entry.key, source.region)]
            ).strip()
            return _FactRow(f"{body} | {token}", emitted=frozenset({token}))
        return _FactRow(body)

    groups, verified, has_scope = [], True, False
    for key in (PIPELINES, PROJECTS):
        sources, reason = current_full_regional_sources(
            directory, key, account_id=project.account_id, partition=project.partition
        )
        verified &= reason is None
        has_scope |= bool(sources)
        groups.append((key, tuple(source for source in sources if region in (None, source.region))))
    rows, coverage = deployment_chain(groups, resources=resources)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [_FactRow(text("filters")), _FactRow(text("limits"))]
    if coverage:
        summary.insert(
            0,
            _FactRow(
                text(
                    "summary",
                    pipelines=sum(row.key == PIPELINES for row in rows),
                    without_approval=sum(
                        row.key == PIPELINES and row.enabled is False for row in rows
                    ),
                    projects=sum(row.key == PROJECTS for row in rows),
                    privileged=sum(row.key == PROJECTS and row.enabled is True for row in rows),
                )
            ),
        )

    def priority(row):
        build = row.key == PROJECTS
        flagged = row.enabled is True if build else row.enabled is False
        return build, not flagged, row.source.region, row.name

    detail_rows, previews = [], {}
    for row in sorted(rows, key=priority):
        kind = "pipeline" if row.key == PIPELINES else "project"
        identity = {"region": row.source.region, "name": row.name, "service": text(kind)}
        state = "unknown" if row.enabled is None else "on" if row.enabled else "off"
        observation = cited(text("row", **identity, status=text(f"{kind}.{state}")), row.source)
        detail_rows.append(observation)
        previews.setdefault(row.key, observation)
        detail_rows.extend(
            cited(text("source", **identity, value=value or text("unknown")), row.source)
            for value in row.sources
        )
    gaps, gap_previews, empty_previews = Counter(), {}, {}
    for row in coverage:
        kind = text("pipeline" if row.key == PIPELINES else "project")
        status = engine_text(f"compute.inventory.status.{row.status}", language)
        rendered = cited(
            text("coverage", region=row.source.region, service=kind, status=status), row.source
        )
        detail_rows.append(rendered)
        if row.gap:
            gaps[status] += 1
            gap_previews.setdefault(row.key, rendered)
        elif row.status == "collected_empty":
            empty_previews.setdefault(row.key, rendered)
    if not verified or not has_scope:
        summary.append(_FactRow(text("no_scope")))
    if gaps:
        statuses = "; ".join(f"{status}={count}" for status, count in sorted(gaps.items()))
        summary.append(_FactRow(text("gaps", statuses=statuses)))
        summary.extend(gap_previews.values())
    if not rows and not gaps and verified and has_scope:
        if (
            coverage
            and resources is None
            and all(row.status == "collected_empty" for row in coverage)
        ):
            summary.append(_FactRow(text("empty")))
            summary.extend(empty_previews.values())
        else:
            summary.append(_FactRow(text("no_rows")))
    details = _pack_item_facts(item, detail_rows, heading=heading) if detail_rows else []
    if details:
        summary.append(
            _FactRow(engine_text("compute.inventory.preview", language, total=1 + len(details)))
        )
        summary.extend(previews.values())
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _phase7_scope_row(directory, project, language):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    source = inventory.get(
        (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
    )
    _, status = enabled_region_coverage(source, current_full_capture_regions(directory, **scope))
    label = engine_text(f"compute.inventory.status.{status}", language)
    body = engine_text("data.enabled_region_coverage", language, status=label)
    tokens = (
        _citation_footer((Origin(source.snapshot, DATA_STORE_REGIONS, source.region),)).split()
        if source.snapshot and source.entry
        else []
    )
    return _FactRow(" | ".join([body, *tokens]), emitted=frozenset(tokens))


def _recovery_review(directory, project, declarations):
    """Saved recovery sources, the joined rows and the logbook declarations they join."""
    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    settings = {}
    for key in (*RECOVERY_KEYS, BACKUP_PROTECTED):
        listed, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key == DATA_STORE_BUCKET_SETTINGS
        )
        settings.update({(key, source.region): source for source in listed})
    return backups_recovery(
        regions, sources, next(iter(locations), None), settings, declarations=declarations, **scope
    )


def _recovery_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.recovery.{key}", language, **values)

    def status(name):
        return text(f"status.{name}")

    def sensitivity(name):
        return engine_text(f"data.sensitivity.{name}", language)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source and source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    view = read_logbook(directory)
    declarations = view.sensitivity_declarations()
    result = _recovery_review(directory, project, declarations)
    selected = None if resources is None else frozenset(resources)
    visible = [
        row
        for row in result.stores
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (selected is None or row.resource in selected)
    ]
    states = Counter(row.declaration.sensitive if row.declaration else "none" for row in visible)
    gaps = defaultdict(Counter)
    for audit in result.coverage:
        if audit.status not in RECOVERY_READABLE:
            gaps[audit.key][audit.status] += 1

    def counts(values):
        return ", ".join(f"{value_}={count}" for value_, count in sorted(values.items())) or "—"

    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(text("summary", count=len(visible))),
        _FactRow(text("by_type", counts=counts(Counter(row.kind for row in visible)))),
        _FactRow(text("by_region", counts=counts(Counter(row.region for row in visible)))),
        _FactRow(
            text(
                "declared",
                counts="; ".join(
                    f"{sensitivity(state)}={states[state]}"
                    for state in ("yes", "no", "unresolved", "none")
                ),
            )
        ),
        *(_FactRow(text(key)) for key in ("filters", "limits")),
        _phase7_scope_row(directory, project, language),
    ]
    if view.problems:
        summary.append(_FactRow(engine_text("data.inventory.sensitivity_incomplete", language)))
    for key, count in (
        ("bucket_region", result.unknown_bucket_regions),
        ("bucket_mismatch", result.unlisted_buckets),
    ):
        if count:
            summary.append(_FactRow(engine_text(f"data.inventory.{key}", language, count=count)))

    proposals = tuple(row for row in visible if row.proposal)
    if proposals and not view.problems:
        summary.append(_FactRow(text("proposal_summary", count=len(proposals))))
    else:
        summary.append(_FactRow(text("no_findings")))
    if result.not_applicable and region is resource_type is resources is None:
        summary.append(_FactRow(text("not_applicable")))
    elif not result.stores:
        summary.append(_FactRow(text("no_stores")))
    if not visible:
        summary.append(_FactRow(text("no_rows")))

    store_rows = [
        cited(
            _recovery_store_line(row, language)
            + " | "
            + engine_text(
                "data.sensitivity.label",
                language,
                status=sensitivity(row.declaration.sensitive if row.declaration else "none"),
            )
            + (
                engine_text(
                    "data.inventory.sensitivity_ref", language, seq=row.declaration.note_seq
                )
                if row.declaration
                else ""
            ),
            *row.sources,
        )
        for row in visible
    ]
    coverage_rows = [
        cited(
            text(
                "coverage",
                evidence=audit.key,
                region=audit.source.region,
                status=status(audit.status),
            ),
            audit.source,
        )
        for audit in result.coverage
        if audit.status not in RECOVERY_READABLE or result.not_applicable
    ]
    details = _pack_item_facts(
        item, chain(store_rows, coverage_rows), heading=heading, compact=True
    )
    summary.append(_FactRow(text("details", total=1 + len(details))))

    def size(rows):
        return len(heading) + sum(len(line.body) + 1 for line in rows)

    limit_rows = [
        _FactRow(
            text("gaps", evidence=key, counts=counts({status(k): v for k, v in states_.items()}))
        )
        for key, states_ in sorted(gaps.items())
    ]
    if size([*summary, *limit_rows]) > _EVIDENCE_PAGE_PAYLOAD:
        # Bounded by evidence types and status classes, not by the number of regions or stores.
        all_states = sum(gaps.values(), Counter())
        limit_rows = [
            _FactRow(
                text(
                    "compact_gaps",
                    evidence=counts({key: sum(states_.values()) for key, states_ in gaps.items()}),
                    counts=counts({status(k): v for k, v in all_states.items()}),
                )
            )
        ]
    summary.extend(limit_rows)
    for row in store_rows[:2]:
        if size([*summary, row]) > _EVIDENCE_PAGE_PAYLOAD:
            break
        summary.append(row)
    rendered = _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )
    if 1 <= page <= 1 + len(details) and not view.problems:
        _propose_recovery_findings(directory, view, declarations, proposals, language)
    return rendered


def _recovery_store_line(row, language):
    def value(field, name):
        return engine_text(f"data.recovery.{field}.{name}", language)

    return engine_text(
        "data.recovery.row",
        language,
        kind=row.kind,
        region=row.region,
        resource=row.resource,
        versioning=value("versioning", row.controls.versioning),
        deletable=value("deletable", row.controls.deletable),
        backups=value("backups", row.controls.backups),
        pitr=value("pitr", row.controls.pitr),
        backtrack=value("versioning", row.controls.backtrack),
        service=value("service", row.backup_service),
    )


def _propose_recovery_findings(directory, initial, declarations, rows, language):
    """Propose once per affirmative declaration; later stores are not suppressed."""

    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    def prior(view):
        return {
            note_id
            for entry in view.entries
            if isinstance(entry, ProposedFinding)
            and entry.item_id == "7.9"
            and entry.category == RECOVERY_CATEGORY
            for note_id in entry.depends_on
        }

    expected = captures(initial)
    recorded = prior(initial)
    for row in rows:
        note_id = row.declaration.note_id
        if note_id in recorded:
            continue

        def guard(view, dependency=note_id):
            if (
                view.problems
                or captures(view) != expected
                or view.sensitivity_declarations() != declarations
                or dependency in prior(view)
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": RECOVERY_CATEGORY,
                    "phase_id": "phase-7",
                    "item_id": "7.9",
                    "severity": "medium",
                    "title": engine_text("data.recovery.finding_title", language),
                    "description": _recovery_store_line(row, language),
                    "depends_on": (note_id,),
                    "citations": tuple(
                        dict.fromkeys(
                            SnapshotCitation(
                                snapshot=source.snapshot, key=source.entry.key, region=source.region
                            )
                            for source in row.sources
                            if source.snapshot and source.entry
                        )
                    ),
                },
                guard=guard,
            )


def _retention_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.retention.{key}", language, **values)

    def shared(key, **values):
        return engine_text(f"data.recovery.{key}", language, **values)

    def status(code):
        return shared(f"status.{code}")

    def value(observation):
        return text(f"value.{observation.code}", amount=observation.amount)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    scope = {"account_id": project.account_id, "partition": project.partition}
    view = read_logbook(directory)
    declarations = view.sensitivity_declarations()
    regions, inventory = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    settings = {}
    for key in retention.SETTINGS_KEYS:
        sources, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key == DATA_STORE_BUCKET_SETTINGS
        )
        settings.update({(key, source.region): source for source in sources})
    result = retention.retention_expiry(
        regions,
        inventory,
        next(iter(locations), None),
        settings,
        declarations=declarations,
    )

    def display_id(row):
        if row.kind == "log_group" and _safe_text(row.resource) != row.resource:
            digest = sha256(f"{row.region}:{row.resource}".encode()).hexdigest()[:20]
            return f"log-ref-{digest}"
        return row.resource

    selected = None if resources is None else frozenset(resources)
    visible = [
        row
        for row in result.rows
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (selected is None or row.resource in selected or display_id(row) in selected)
    ]
    proposals = [row for row in visible if row.proposal and not view.problems]
    states = Counter(
        row.declaration.sensitive if row.declaration else "none"
        for row in visible
        if row.kind not in ("log_group", "backup_plan")
    )

    def counts(values):
        return ", ".join(f"{key}={count}" for key, count in sorted(values.items())) or "—"

    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text(
                "summary",
                count=len(visible),
                counts=counts(Counter(row.kind for row in visible)),
                regions=len({row.region for row in visible}),
            )
        ),
        _FactRow(
            shared(
                "declared",
                counts="; ".join(
                    f"{engine_text(f'data.sensitivity.{state}', language)}={states[state]}"
                    for state in ("yes", "no", "unresolved", "none")
                ),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("limits")),
        _phase7_scope_row(directory, project, language),
        _FactRow(text("proposals", count=len(proposals)) if proposals else text("no_findings")),
    ]
    if view.problems:
        summary.append(_FactRow(engine_text("data.inventory.sensitivity_incomplete", language)))
    for key, count in (
        ("bucket_region", result.unknown_bucket_regions),
        ("bucket_mismatch", result.unlisted_buckets),
    ):
        if count:
            summary.append(_FactRow(engine_text(f"data.inventory.{key}", language, count=count)))
    if result.not_applicable and region is resource_type is resources is None:
        summary.append(_FactRow(text("not_applicable")))
    if not visible:
        summary.append(_FactRow(text("no_rows")))

    preview, details = [], []
    for row in visible:
        prefix = f"{row.kind} | {row.region} | {display_id(row)}"
        body = f"{prefix} | {value(row.value)}"
        if row.kind not in ("log_group", "backup_plan"):
            state = row.declaration.sensitive if row.declaration else "none"
            body += " | " + engine_text(
                "data.sensitivity.label",
                language,
                status=engine_text(f"data.sensitivity.{state}", language),
            )
            if row.declaration:
                body += engine_text(
                    "data.inventory.sensitivity_ref", language, seq=row.declaration.note_seq
                )
        fact_row = cited(body, *row.sources)
        details.append(fact_row)
        if len(preview) < 2:
            preview.append(fact_row)
        for rule in row.rules:
            label = text(f"rule.{rule.code}", index=rule.index)
            settings_ = "; ".join(value(setting) for setting in rule.values)
            details.append(cited(f"{label} | {prefix} | {settings_}", *row.sources))

    gaps = defaultdict(Counter)
    for audit in result.coverage:
        gap = audit.status not in retention.READABLE
        if gap:
            gaps[audit.key][status(audit.status)] += 1
        if gap or result.not_applicable:
            details.append(
                cited(
                    shared(
                        "coverage",
                        evidence=audit.key,
                        region=audit.source.region,
                        status=status(audit.status),
                    ),
                    audit.source,
                )
            )
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(_FactRow(text("details", total=1 + len(detail_pages))))

    def size(rows):
        return len(heading) + sum(len(row.body) + 1 for row in rows)

    limit_rows = [
        _FactRow(shared("gaps", evidence=key, counts=counts(states_)))
        for key, states_ in sorted(gaps.items())
    ]
    if size([*summary, *limit_rows]) > _EVIDENCE_PAGE_PAYLOAD:
        limit_rows = [
            _FactRow(
                shared(
                    "compact_gaps",
                    evidence=counts({key: sum(states_.values()) for key, states_ in gaps.items()}),
                    counts=counts(sum(gaps.values(), Counter())),
                )
            )
        ]
    summary.extend(limit_rows)
    for row in preview:
        if size([*summary, row]) > _EVIDENCE_PAGE_PAYLOAD:
            break
        summary.append(row)
    rendered = _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )
    if proposals and 1 <= page <= 1 + len(detail_pages):
        _propose_retention_findings(directory, view, declarations, proposals, language)
    return rendered


def _propose_retention_findings(directory, initial, declarations, rows, language):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    def prior(view):
        return {
            note
            for entry in view.entries
            if isinstance(entry, ProposedFinding)
            and entry.item_id == retention.ITEM
            and entry.category == retention.CATEGORY
            for note in entry.depends_on
        }

    expected, recorded = captures(initial), prior(initial)
    for row in rows:
        note_id = row.declaration.note_id
        if note_id in recorded:
            continue

        def guard(view, dependency=note_id):
            if (
                view.problems
                or captures(view) != expected
                or view.sensitivity_declarations() != declarations
                or dependency in prior(view)
            ):
                raise SkipProposal

        observed = engine_text(f"data.retention.value.{row.value.code}", language)
        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": retention.CATEGORY,
                    "phase_id": "phase-7",
                    "item_id": retention.ITEM,
                    "severity": "low",
                    "title": engine_text("data.retention.finding_title", language),
                    "description": engine_text(
                        "data.retention.finding_description",
                        language,
                        row=f"{row.kind} | {row.region} | {row.resource} | {observed}",
                    ),
                    "depends_on": (note_id,),
                    "citations": tuple(
                        dict.fromkeys(
                            SnapshotCitation(
                                snapshot=source.snapshot, key=source.entry.key, region=source.region
                            )
                            for source in row.sources
                            if source.snapshot and source.entry
                        )
                    ),
                },
                guard=guard,
            )


def _logsrc_sources(directory: Path, project: ProjectModel):
    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, *log_sources.INVENTORY_GLOBAL_KEYS),
        regional_keys=(),
    )
    for key in (*log_sources.REGIONAL_KEYS, *trail_log.REGIONAL_KEYS):
        captured, _ = current_full_regional_sources(directory, key, **scope)
        sources.update({(key, source.region): source for source in captured})
    for key in log_sources.FULL_GLOBAL_KEYS:
        captured, _ = current_full_regional_sources(directory, key, global_key=True, **scope)
        sources.update({(key, source.region): source for source in captured})
    return regions, sources


_LOGSRC_STATUSES = ("not_collected", "access_denied", "error", "malformed", "service_disabled")
_LOGSRC_REGION_NAMES = 6


def _logsrc_text(language):
    def text(name, /, **values):
        return engine_text(f"logsrc.{name}", language, **values)

    return text


def _logsrc_status(text, status):
    return text(f"status.{status}") if status in _LOGSRC_STATUSES else text("status.unknown")


def _logsrc_region_names(text, where):
    names = sorted(set(where))
    shown = ", ".join(names[:_LOGSRC_REGION_NAMES])
    extra = len(names) - _LOGSRC_REGION_NAMES
    return f"{shown}, {text('limit.more_regions', count=extra)}" if extra > 0 else shown


def _logsrc_limit_rows(text, review, region, budget):
    """One row per key and status naming its regions, within budget characters."""
    groups: dict[tuple[str, str], list[str]] = {}
    for limit in review.limits:
        if region in (None, limit.region):
            groups.setdefault((limit.key, limit.status), []).append(limit.region)
    return _collapsed_limit_rows(text, groups, budget)


def _gap_limit_rows(text, gaps, budget):
    """Trail and retention gaps as (key, region, status), collapsed like the 9.5 limits."""
    groups: dict[tuple[str, str], list[str]] = {}
    for key, region, status in gaps:
        groups.setdefault((key, status), []).append(region)
    return _collapsed_limit_rows(text, groups, budget)


def _collapsed_limit_rows(text, groups, budget):
    """Rows that do not fit are counted in one closing row that names the region filter.

    Page one never overflows, and every hidden limit is still declared.
    """
    bodies = [
        text(
            "limit.gap",
            key=key,
            regions=_logsrc_region_names(text, where),
            status=_logsrc_status(text, status),
        )
        for (key, status), where in groups.items()
    ]
    # The closing row is reserved at its longest, so the total never exceeds the budget.
    reserve = len(text("limit.more_rows", count=len(bodies))) + 1 if bodies else 0
    kept: list[str] = []
    used = 0
    for body in bodies:
        if used + len(body) + 1 > budget - reserve:
            break
        kept.append(body)
        used += len(body) + 1
    if len(kept) < len(bodies):
        kept.append(text("limit.more_rows", count=len(bodies) - len(kept)))
    return [_FactRow(body) for body in kept]


def _logsrc_detail(text, detail):
    return " · ".join(
        text(f"detail.{part}") if part in log_sources.DETAIL_CODES else part
        for part in detail.split(" · ")
    )


def _logsrc_destinations(language, text, found):
    return [
        text(
            "row.destination",
            service=engine_text(f"central.class.{item.service}", language),
            account=text(f"account.{item.position}"),
        )
        for item in found.destinations
    ] or [
        text("row.unknown_destination") if found.destination_unknown else text("row.no_destination")
    ]


def _logsrc_source_pages(
    item, heading, review, text, language, page, project, region, kind, outside=()
):
    totals = Counter(source.state for source in review.sources)
    families = log_sources.family_counts(review)
    summary = [
        _FactRow(
            text(
                "summary",
                count=len(review.sources),
                on=totals[log_sources.ON],
                off=totals[log_sources.OFF],
                unknown=totals[log_sources.UNKNOWN],
                error=totals[log_sources.ERROR],
                configured=totals[log_sources.CONFIGURED],
                regions=len(review.regions),
            )
        )
    ]
    for family in log_sources.FAMILIES:
        counts = families[family]
        summary.append(
            _FactRow(
                text(
                    "summary.family",
                    family=text(f"family.{family}"),
                    count=sum(counts.values()),
                    on=counts[log_sources.ON],
                    off=counts[log_sources.OFF],
                    unknown=counts[log_sources.UNKNOWN],
                    error=counts[log_sources.ERROR],
                    configured=counts[log_sources.CONFIGURED],
                )
            )
        )
    summary.append(
        _FactRow(
            text(
                "summary.partial",
                partial=totals[log_sources.NOT_CLASSIC] + totals[log_sources.NO_ACCESS],
            )
        )
    )
    summary.append(_FactRow(text("filters")))
    summary.extend(
        _FactRow(text(f"limit.{name}"))
        for name in (
            "unknown_not_off",
            "flow_resource",
            "waf_scope",
            "flow_expiry",
            "cloudfront_classic",
            "api_access",
            "s3_account",
            "destinations_unsaved",
        )
    )
    summary.append(_FactRow(text("limit.functions")))
    summary.append(_FactRow(text("limit.no_findings")))
    # Limits come before detail rows; the closing row keeps page one within its payload.
    summary.extend(_scope_rows(text, review.regions, outside))
    base = len(heading) + sum(len(row.body) + 1 for row in summary)
    summary.extend(_logsrc_limit_rows(text, review, region, _EVIDENCE_PAGE_PAYLOAD - base - 200))
    rows = []
    for found in review.sources:
        if region not in (None, found.region) or (kind is not None and found.family != kind):
            continue
        detail = f" | {_logsrc_detail(text, found.detail)}" if found.detail else ""
        body = text(
            "row.source",
            family=text(f"family.{found.family}"),
            region=found.region,
            identity=found.identity,
            state=text(f"state.{found.state}"),
            detail=detail,
        )
        parts = [body, *_logsrc_destinations(language, text, found)]
        rows.append(_discovery_cited(" | ".join(parts), *found.sources))
    if not rows:
        summary.append(_FactRow(text("none")))
    return _detection_tail(item, heading, summary, rows, rows[:2], language, page, project)


def _logsrc_central_pages(item, heading, review, text, language, page, project, region, outside=()):
    counts = log_sources.destination_counts(review)

    def position(name):
        return sum(number for (_, where), number in counts.items() if where == name)

    def service(name):
        return sum(number for (kind, _), number in counts.items() if kind == name)

    trails = Counter(trail.destination for trail in review.trails.trails)
    summary = [
        _FactRow(
            text(
                "central.summary",
                own=position("own"),
                outside=position("outside"),
                unflagged=position("unflagged"),
                unknown=position("unknown"),
            )
        ),
        _FactRow(
            text(
                "central.by_class",
                logs=service("logs"),
                s3=service("s3"),
                firehose=service("firehose"),
                other=service("other"),
            )
        ),
        _FactRow(
            text(
                "central.trails",
                own=trails["own"],
                outside=trails["outside"],
                none=trails["none"],
                unknown=trails["unknown"],
            )
        ),
    ]
    summary.extend(
        _FactRow(text(f"limit.{name}"))
        for name in (
            "centralization_optional",
            "s3_account",
            "destinations_unsaved",
            "no_findings",
        )
    )
    # Limits come before detail rows; the closing row keeps page one within its payload.
    summary.extend(_scope_rows(text, review.regions, outside))
    base = len(heading) + sum(len(row.body) + 1 for row in summary)
    summary.extend(_logsrc_limit_rows(text, review, region, _EVIDENCE_PAGE_PAYLOAD - base - 200))
    rows = []
    for found in review.sources:
        if region not in (None, found.region) or not (
            found.destinations or found.destination_unknown
        ):
            continue
        body = " | ".join(
            [text(f"family.{found.family}"), found.region, found.identity]
            + _logsrc_destinations(language, text, found)
        )
        rows.append(_discovery_cited(body, *found.sources))
    for trail in review.trails.trails:
        if region not in (None, trail.home_region):
            continue
        destination = {
            "own": text("account.own"),
            "outside": text("account.outside"),
            "none": text("row.no_destination"),
        }.get(trail.destination, text("row.unknown_destination"))
        body = text("row.trail", region=trail.home_region, name=trail.name, destination=destination)
        rows.append(_discovery_cited(body, *trail.sources))
    if not rows:
        summary.append(_FactRow(text("none")))
    return _detection_tail(item, heading, summary, rows, rows[:2], language, page, project)


def _logsrc_pages(directory, item, project, page, *, region, resource_type):
    language = resolve_project_language(project.language)
    text = _logsrc_text(language)
    regions, sources = _logsrc_sources(directory, project)
    inside, outside = _confirmed_split(directory, project, regions)
    review = log_sources.log_source_review(inside, sources)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    if item.id == log_sources.ITEM_SOURCES:
        return _logsrc_source_pages(
            item, heading, review, text, language, page, project, region, resource_type, outside
        )
    return _logsrc_central_pages(
        item, heading, review, text, language, page, project, region, outside
    )


_PAGE_TAIL_RESERVE = 800  # rows after the limits on page one: incomplete, proposals, details


def _confirmed_split(directory, project, regions):
    """Enabled regions inside the confirmed full snapshot scope, and those outside it.

    Regions outside the scope are never read. They are declared once on page one, not as
    gaps, and they do not block findings for the regions inside. Without a confirmed scope
    every enabled region stays inside, so missing evidence is still a gap.
    """
    scope = {"account_id": project.account_id, "partition": project.partition}
    confirmed = set(current_full_capture_regions(directory, **scope)) - {"global"}
    if not confirmed:
        return tuple(regions), ()
    inside = tuple(region for region in regions if region in confirmed)
    outside = tuple(region for region in regions if region not in confirmed)
    return inside, outside


def _scope_rows(text, inside, outside):
    """Enabled and in-scope counts, plus the one limit row for regions outside the scope."""
    rows = [_FactRow(text("scope.counts", enabled=len(inside) + len(outside), inside=len(inside)))]
    if outside:
        named = _logsrc_region_names(text, outside)
        rows.append(_FactRow(text("scope.out_of_scope", count=len(outside), regions=named)))
    return rows


def _trail_review_sources(directory: Path, project: ProjectModel):
    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, trail_log.INVENTORY_BUCKETS),
        regional_keys=(),
    )
    for key in trail_log.REGIONAL_KEYS:
        captured, _ = current_full_regional_sources(directory, key, **scope)
        sources.update({(key, source.region): source for source in captured})
    inside, outside = _confirmed_split(directory, project, regions)
    return inside, outside, sources


def _trail_pages(directory, item, project, page, *, region, resources, exclusions):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.trails.{key}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def listed(values):
        return ", ".join(sorted(values)) or text("none")

    regions, outside, sources = _trail_review_sources(directory, project)
    review = trail_log.trail_review(regions, sources)
    selected = None if resources is None else frozenset(resources)
    visible = [
        trail
        for trail in review.trails
        if region in (None, trail.home_region)
        and (selected is None or trail.name in selected or trail.arn in selected)
    ]
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    counts = Counter(
        {
            "count": len(visible),
            "multi": sum(t.multi_region is True for t in visible),
            "logging": sum(t.state == "logging" for t in visible),
            "stopped": sum(t.state == "stopped" for t in visible),
            "organization": sum(t.scope == "organization" for t in visible),
        }
    )
    if exclusions:
        summary = [
            _FactRow(
                text(
                    "exclusions_summary",
                    count=len(visible),
                    management=sum(t.management == "yes" for t in visible),
                    excluded=listed({s for t in visible for s in t.excluded_sources}),
                    families=listed({f for t in visible for f in t.data_families}),
                )
            ),
            _FactRow(text("exclusions_statement")),
        ]
    else:
        summary = [
            _FactRow(
                text(
                    "summary",
                    count=counts["count"],
                    multi=counts["multi"],
                    logging=counts["logging"],
                    stopped=counts["stopped"],
                    organization=counts["organization"],
                    regions=len(regions),
                )
            ),
            _FactRow(text("statement")),
            _FactRow(text("classes")),
        ]
    summary.append(_FactRow(text("filters")))
    summary.append(_FactRow(text("limits")))
    summary.extend(_scope_rows(_logsrc_text(language), regions, outside))
    base = len(heading) + sum(len(row.body) + 1 for row in summary)
    budget = _EVIDENCE_PAGE_PAYLOAD - base - _PAGE_TAIL_RESERVE
    summary.extend(_gap_limit_rows(_logsrc_text(language), review.gaps, budget))
    if not review.complete and not exclusions:
        summary.append(_FactRow(text("incomplete")))
    if not review.inventory_readable:
        summary.append(_FactRow(text("inventory_gap")))
    if not exclusions:
        proposals = [] if not review.complete else review.proposals()
        summary.append(
            _FactRow(text("proposals", count=len(proposals)))
            if proposals
            else _FactRow(text("no_findings"))
        )
    if not visible:
        summary.append(_FactRow(text("no_rows")))

    details, apart = [], []
    for trail in sorted(visible, key=lambda t: (t.scope == "organization", t.home_region, t.name)):
        if trail.scope == "organization" and not apart:
            apart.append(_FactRow(text("apart")))
        if exclusions:
            body = text(
                "exclusion_row",
                name=trail.name,
                region=trail.home_region,
                management=text(f"management.{trail.management}"),
                read_write=", ".join(
                    text("read_write_unknown") if value == "unknown" else value
                    for value in trail.read_write
                )
                or text("none"),
                excluded=", ".join(trail.excluded_sources) or text("none"),
                families=", ".join(trail.data_families) or text("none"),
            )
        else:
            body = text(
                "row",
                name=trail.name,
                region=trail.home_region,
                scope=text(f"scope.{trail.scope}"),
                state=text(f"state.{trail.state}"),
                destination=text(f"destination.{trail.destination}"),
            )
        row = cited(body, *trail.sources)
        (apart if trail.scope == "organization" else details).append(row)
    details = details + apart
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(_FactRow(text("details", total=1 + len(detail_pages))))
    rendered = _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )
    if (
        not exclusions
        and review.complete
        and review.proposals()
        and 1 <= page <= 1 + len(detail_pages)
    ):
        _propose_trail_findings(directory, review, language)
    return rendered


_TRAIL_BUCKETS = TRAIL_DESTINATION_KEYS[1]  # s3/trail_destinations, the bucket review key


def _trail_store_sources(directory: Path, project: ProjectModel):
    """Trail review sources plus flow logs and the trail bucket review of items 9.3 and 9.4."""
    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, outside, sources = _trail_review_sources(directory, project)
    flow_logs, _ = current_full_regional_sources(directory, trail_retention.FLOW_LOGS, **scope)
    sources.update({(trail_retention.FLOW_LOGS, source.region): source for source in flow_logs})
    buckets, _ = current_full_regional_sources(directory, _TRAIL_BUCKETS, global_key=True, **scope)
    return regions, outside, sources, next(iter(buckets), None)


def _retention_result(directory: Path, project: ProjectModel):
    scope = {"account_id": project.account_id, "partition": project.partition}
    view = read_logbook(directory)
    declarations = view.sensitivity_declarations()
    regions, inventory = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    settings = {}
    for key in retention.SETTINGS_KEYS:
        captured, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key == DATA_STORE_BUCKET_SETTINGS
        )
        settings.update({(key, source.region): source for source in captured})
    result = retention.retention_expiry(
        regions,
        inventory,
        next(iter(locations), None),
        settings,
        declarations=declarations,
    )
    return result, settings, view


def _phase9_citation(*sources):
    tokens = _citation_footer(
        Origin(source.snapshot, source.entry.key, source.region)
        for source in sources
        if source.snapshot and source.entry
    ).split()
    return tokens


def _page_filters(region, resources):
    selected = None if resources is None else frozenset(resources)

    def keep(trail):
        return region in (None, trail.home_region) and (
            selected is None or trail.name in selected or trail.arn in selected
        )

    return keep


def _protection_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.protection.{key}", language, **values)

    def trail_text(key, **values):
        return engine_text(f"data.trails.{key}", language, **values)

    def cited(body, *sources):
        tokens = _phase9_citation(*sources)
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    regions, outside, sources, bucket_source = _trail_store_sources(directory, project)
    review = trail_log.trail_review(regions, sources)
    destinations = trail_destination_review(
        TrailDestinationSources(
            trails=tuple(
                source
                for (key, _), source in sorted(sources.items())
                if key == trail_log.DESCRIPTIONS
            ),
            buckets=bucket_source,
            keys=(),
        ),
        account_id=project.account_id,
        partition=project.partition,
    )
    store = protection.protection_review(review, sources, destinations, bucket_source)
    keep = _page_filters(region, resources)
    visible = [row for row in store.rows if keep(row.trail)]
    proposals = store.proposals()
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text(
                "summary",
                count=len(visible),
                disabled=sum(row.integrity == "disabled" for row in visible),
                protected=sum(row.deletion == "protected" for row in visible),
                unprotected=sum(row.deletion == "unprotected" for row in visible),
            )
        ),
        _FactRow(text("statement")),
        _FactRow(text("classes")),
        _FactRow(text("filters")),
        _FactRow(text("limits")),
    ]
    unreadable = sum(
        row.trail.destination == "own" and row.versioning == "unknown" for row in visible
    )
    if unreadable:
        summary.append(_FactRow(text("unreadable", count=unreadable)))
    summary.extend(_scope_rows(_logsrc_text(language), regions, outside))
    base = len(heading) + sum(len(row.body) + 1 for row in summary)
    budget = _EVIDENCE_PAGE_PAYLOAD - base - _PAGE_TAIL_RESERVE
    summary.extend(_gap_limit_rows(_logsrc_text(language), review.gaps, budget))
    if bucket_source is None or bucket_source.status not in ("collected", "collected_empty"):
        summary.append(
            _FactRow(
                trail_text(
                    "gap",
                    evidence=_TRAIL_BUCKETS,
                    region="global",
                    status=getattr(bucket_source, "status", "not_collected"),
                )
            )
        )
    if not review.complete:
        summary.append(_FactRow(trail_text("incomplete")))
    summary.append(
        _FactRow(text("proposals", count=len(proposals)) if proposals else text("no_findings"))
    )
    if not visible:
        summary.append(_FactRow(text("no_rows")))

    details = []
    for row in sorted(
        visible, key=lambda item_row: (item_row.trail.home_region, item_row.trail.name)
    ):
        body = text(
            "row",
            name=row.trail.name,
            region=row.trail.home_region,
            destination=trail_text(f"destination.{row.trail.destination}"),
            integrity=text(f"value.integrity.{row.integrity}"),
            encryption=text(f"value.encryption.{row.encryption}"),
            versioning=text(f"value.versioning.{row.versioning}"),
            mfa=text(f"value.mfa_delete.{row.mfa_delete}"),
            lock=text(f"value.object_lock.{row.object_lock}"),
            deletion=text(f"value.deletion.{row.deletion}"),
        )
        details.append(cited(body, *row.sources))
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(_FactRow(trail_text("details", total=1 + len(detail_pages))))
    rendered = _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )
    if proposals and 1 <= page <= 1 + len(detail_pages):
        _propose_item_findings(
            directory,
            item_id=protection.ITEM,
            category=protection.CATEGORY,
            severity="medium",
            phase_id="phase-9",
            title_key="data.protection.finding.title",
            description_key="data.protection.finding.description",
            language=language,
            findings=[
                (
                    f"trail {row.trail.name} | {row.trail.home_region} | integrity validation "
                    f"disabled | deletion protection not protected",
                    row.sources,
                )
                for row in proposals
            ],
        )
    return rendered


def _trail_retention_pages(directory, item, project, page, *, region, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.retention_trails.{key}", language, **values)

    def trail_text(key, **values):
        return engine_text(f"data.trails.{key}", language, **values)

    def cited(body, *sources):
        tokens = _phase9_citation(*sources)
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    regions, outside, sources, _ = _trail_store_sources(directory, project)
    review = trail_log.trail_review(regions, sources)
    result, settings, log_view = _retention_result(directory, project)
    recorded = {
        (row.kind, row.region, row.resource)
        if row.kind == "log_group"
        else (row.kind, row.resource)
        for row in result.rows
        if row.proposal and not log_view.problems
    }
    retention_review = trail_retention.trail_retention_review(
        review, {**sources, **settings}, regions, recorded=recorded
    )
    keep = _page_filters(region, resources)
    visible = [row for row in retention_review.rows if keep(row.trail)]
    proposals = retention_review.proposals()
    flow = retention_review.flow_logs
    heading = f"{item.id} | {get_item_title(item.id, language)}"

    def value(destination):
        if destination.kind in ("outside", "unknown") or destination.days is None:
            return text("unknown")
        if destination.days == "never":
            return text("never")
        return text("days", amount=destination.days)

    def describe(row):
        parts = []
        for destination in row.destinations:
            label = text(
                "destination", kind=text(f"kind.{destination.kind}"), value=value(destination)
            )
            if len(row.destinations) == 1 and destination.kind in ("bucket", "log_group"):
                label = f"{label} ({text('only')})"
            parts.append(label)
        if row.recorded:
            parts.append(text("recorded"))
        return ", ".join(parts) or trail_text("none")

    summary = [
        _FactRow(
            text(
                "summary",
                count=len(visible),
                buckets=sum(d.kind == "bucket" for row in visible for d in row.destinations),
                groups=sum(d.kind == "log_group" for row in visible for d in row.destinations),
            )
        ),
        _FactRow(text("statement")),
        _FactRow(
            text(
                "flow_logs",
                count=flow.count,
                types=", ".join(f"{kind}={count}" for kind, count in flow.types)
                or trail_text("none"),
            )
        ),
        _FactRow(text("limits")),
        _FactRow(text("filters")),
    ]
    summary.extend(_scope_rows(_logsrc_text(language), regions, outside))
    base = len(heading) + sum(len(row.body) + 1 for row in summary)
    budget = _EVIDENCE_PAGE_PAYLOAD - base - _PAGE_TAIL_RESERVE
    summary.extend(_gap_limit_rows(_logsrc_text(language), retention_review.gaps, budget))
    if not review.complete:
        summary.append(_FactRow(trail_text("incomplete")))
    summary.append(
        _FactRow(text("proposals", count=len(proposals)) if proposals else text("no_findings"))
    )
    if not visible:
        summary.append(_FactRow(text("no_rows")))

    details = []
    for row in sorted(
        visible, key=lambda item_row: (item_row.trail.home_region, item_row.trail.name)
    ):
        body = text(
            "row",
            name=row.trail.name,
            region=row.trail.home_region,
            destinations=describe(row),
        )
        details.append(
            cited(body, *row.trail.sources, *(s for d in row.destinations for s in d.sources))
        )
    if resources is None:
        for link in flow.linked:
            if region not in (None, link.region):
                continue
            body = text(
                "flow_row", group=link.group, region=link.region, value=value(link.destination)
            )
            details.append(cited(body, *link.sources))
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(_FactRow(trail_text("details", total=1 + len(detail_pages))))
    rendered = _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )
    if proposals and 1 <= page <= 1 + len(detail_pages):
        _propose_item_findings(
            directory,
            item_id=trail_retention.ITEM,
            category=trail_retention.CATEGORY,
            severity="low",
            phase_id="phase-9",
            title_key="data.retention_trails.finding.title",
            description_key="data.retention_trails.finding.description",
            language=language,
            findings=[
                (
                    f"trail {row.trail.name} | {row.trail.home_region} | "
                    f"{row.destinations[0].kind} | {row.destinations[0].days} days",
                    (*row.trail.sources, *row.destinations[0].sources),
                )
                for row in proposals
            ],
        )
    return rendered


def _propose_item_findings(
    directory,
    *,
    item_id,
    category,
    severity,
    phase_id,
    title_key,
    description_key,
    language,
    findings,
):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    def prior(view):
        return {
            (entry.category, entry.description)
            for entry in view.entries
            if isinstance(entry, ProposedFinding) and entry.item_id == item_id
        }

    initial = read_logbook(directory)
    expected, recorded = captures(initial), prior(initial)
    for row, cited_sources in findings:
        description = engine_text(description_key, language, row=row)
        if (category, description) in recorded:
            continue

        def guard(view, key=(category, description)):
            if view.problems or captures(view) != expected or key in prior(view):
                raise SkipProposal

        citations = tuple(
            dict.fromkeys(
                SnapshotCitation(
                    snapshot=source.snapshot, key=source.entry.key, region=source.region
                )
                for source in cited_sources
                if source.snapshot and source.entry
            )
        )
        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": category,
                    "phase_id": phase_id,
                    "item_id": item_id,
                    "severity": severity,
                    "title": engine_text(title_key, language),
                    "description": description,
                    "citations": citations,
                },
                guard=guard,
            )


def _propose_trail_findings(directory, review, language):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    def prior(view):
        return {
            (entry.category, entry.description)
            for entry in view.entries
            if isinstance(entry, ProposedFinding) and entry.item_id == trail_log.ITEM_TRAILS
        }

    initial = read_logbook(directory)
    expected, recorded = captures(initial), prior(initial)
    for category, _dependency, trail in review.proposals():
        row = (
            f"trail {trail.name} | {trail.home_region} | {trail.scope} | stopped"
            if trail is not None
            else "account | no multi-region trail"
        )
        description = engine_text(f"data.trails.finding.{category}.description", language, row=row)
        if (category, description) in recorded:
            continue

        def guard(view, description=description, category=category):
            if (
                view.problems
                or captures(view) != expected
                or (category, description) in prior(view)
            ):
                raise SkipProposal

        cited = review.sources if trail is None else trail.sources
        citations = tuple(
            dict.fromkeys(
                SnapshotCitation(
                    snapshot=source.snapshot, key=source.entry.key, region=source.region
                )
                for source in cited
                if source.snapshot and source.entry
            )
        )
        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": category,
                    "phase_id": "phase-9",
                    "item_id": trail_log.ITEM_TRAILS,
                    "severity": "high",
                    "title": engine_text(f"data.trails.finding.{category}.title", language),
                    "description": description,
                    "citations": citations,
                },
                guard=guard,
            )


def _macie_review(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    sources = {}
    for key in discovery.KEYS:
        rows, _ = current_full_regional_sources(directory, key, **scope)
        sources.update(((key, row.region), row) for row in rows)
    return discovery.macie_discovery(
        sources,
        inventory.get(
            (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
        ),
    )


def _discovery_summary_tail(item, heading, summary, details, preview, language, page, project):
    """Place the limits and a cited preview on page 1, then render the requested page."""
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(
            _FactRow(
                engine_text(
                    "data.macie.details"
                    if item.id == discovery.DISCOVERY_ITEM
                    else "data.misplaced.details",
                    language,
                    total=1 + len(detail_pages),
                )
            )
        )

    def size(rows):
        return len(heading) + sum(len(row.body) + 1 for row in rows)

    for row in preview:
        if size([*summary, row]) > _EVIDENCE_PAGE_PAYLOAD:
            break
        summary.append(row)
    return _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )


def _discovery_cited(body, *sources):
    tokens = _citation_footer(
        Origin(source.snapshot, source.entry.key, source.region)
        for source in sources
        if source.snapshot and source.entry
    ).split()
    return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))


def _discovery_status(code, language):
    key = "data.macie.status.not_enabled" if code == discovery.NOT_NEEDED else None
    return engine_text(key or f"data.recovery.status.{code}", language)


def _discovery_gap_rows(coverages, language):
    """Counts of unread evidence by key and one cited row per gap."""
    gaps, rows = defaultdict(Counter), []
    for audit in coverages:
        if audit.status in discovery.READABLE or audit.status == discovery.NOT_NEEDED:
            continue
        label = _discovery_status(audit.status, language)
        gaps[audit.key][label] += 1
        rows.append(
            _discovery_cited(
                engine_text(
                    "data.recovery.coverage",
                    language,
                    evidence=audit.key,
                    region=audit.source.region,
                    status=label,
                ),
                audit.source,
            )
        )
    limits = [
        _FactRow(
            engine_text(
                "data.recovery.gaps",
                language,
                evidence=key,
                counts=", ".join(f"{label}={n}" for label, n in sorted(states.items())),
            )
        )
        for key, states in sorted(gaps.items())
    ]
    return limits, rows


def _discovery_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.macie.{key}", language, **values)

    review = _macie_review(directory, project)
    selected = None if resources is None else frozenset(resources)
    session_label, job_label = text("label.session"), text("label.job")
    rows = []
    for current in review.regions:
        if region not in (None, current.region):
            continue
        if resource_type in (None, "session") and selected is None:
            rows.append(
                _discovery_cited(
                    f"{session_label} | {current.region} | {text(f'state.{current.state}')}",
                    current.session.source,
                )
            )
        if resource_type in (None, "classification_job"):
            for job in current.jobs:
                if selected is not None and job.job_id not in selected:
                    continue
                answer = {True: "yes", False: "no"}.get(job.last_run_error)
                body = text(
                    "job",
                    id=job.job_id,
                    type=job.job_type,
                    status=job.status,
                    created=job.created or "—",
                    error=text(answer) if answer else "—",
                )
                rows.append(
                    _discovery_cited(
                        f"{job_label} | {current.region} | {body}", current.jobs_coverage.source
                    )
                )
    states = Counter(current.state for current in review.regions)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text(
                "summary",
                rows=len(rows),
                enabled=states["enabled"],
                paused=states["paused"],
                off=states["not_enabled"],
                unknown=states["unknown"],
                jobs=sum(len(current.jobs) for current in review.regions),
            )
        ),
        _FactRow(text("filters")),
        _FactRow(text("limits")),
        _phase7_scope_row(directory, project, language),
        _FactRow(text("no_findings")),
    ]
    if not rows:
        summary.append(_FactRow(text("no_rows")))
    coverages = [
        audit
        for current in review.regions
        for audit in (current.session, current.jobs_coverage)
        if region in (None, current.region)
    ]
    limits, gap_rows = _discovery_gap_rows(
        [audit for current in review.regions for audit in (current.session, current.jobs_coverage)],
        language,
    )
    summary.extend(limits)
    visible_gaps = _discovery_gap_rows(coverages, language)[1]
    return _discovery_summary_tail(
        item, heading, summary, [*rows, *visible_gaps], rows[:2], language, page, project
    )


def _misplaced_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.misplaced.{key}", language, **values)

    review = _macie_review(directory, project)
    creds = _credential_review(directory, project)
    selected = None if resources is None else frozenset(resources)

    def wanted(kind, region_name, identifier):
        return (
            region in (None, region_name)
            and resource_type in (None, kind)
            and (selected is None or identifier in selected)
        )

    groups = {}
    for marker in creds.markers:
        entry = groups.setdefault((marker.source.region, marker.code, marker.kind), [0, marker])
        entry[0] += 1
    rows = []
    for (region_name, code, kind), (count, marker) in sorted(groups.items()):
        if wanted("marker_group", region_name, code):
            body = " | ".join(
                (
                    text("label.marker_group"),
                    region_name,
                    engine_text(f"data.credentials.source.{code}", language),
                    engine_text(f"data.credentials.kind.{kind}", language),
                    text("count", count=count),
                )
            )
            rows.append(_discovery_cited(body, marker.source))
    used = [current for current in review.regions if current.counts is not None]
    findings = sum(current.counts.total for current in used)
    for current in used:
        counts = current.counts
        for kind, values in (
            ("macie_type", counts.types),
            ("macie_severity", counts.severities),
            ("macie_bucket", counts.buckets),
        ):
            for key, count in values:
                if wanted(kind, current.region, key):
                    shown = text(f"severity.{key}") if kind == "macie_severity" else key
                    rows.append(
                        _discovery_cited(
                            f"{text(f'label.{kind}')} | {current.region} | {shown} | "
                            + text("count", count=count),
                            current.counts_coverage.source,
                        )
                    )
    known = [row for row in creds.coverage if row.source.region != "unknown"]
    incomplete = sum(row.status != "collected" for row in known)
    scope_verified = creds.scope.status == "collected"
    if incomplete or not scope_verified:
        coverage = engine_text(
            "data.credentials.incomplete", language, unread=incomplete, total=len(known)
        )
        if not scope_verified:
            coverage += " " + engine_text("data.credentials.scope_unverified", language)
    else:
        coverage = engine_text("data.credentials.complete", language)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text(
                "summary",
                markers=len(creds.markers),
                findings=findings,
                used=len(used),
                total=len(review.regions),
            )
        ),
        _FactRow(coverage),
        _FactRow(text("filters")),
        _FactRow(text("detector")),
        _FactRow(text("privacy")),
        _FactRow(text("limits")),
        _phase7_scope_row(directory, project, language),
        _FactRow(text("no_findings")),
    ]
    if len(used) < len(review.regions):
        summary.append(
            _FactRow(text("gap", count=len(review.regions) - len(used), total=len(review.regions)))
        )
    if differing := sum(not current.counts.consistent for current in used):
        summary.append(_FactRow(text("inconsistent", count=differing)))
    if not rows:
        summary.append(_FactRow(text("no_rows")))
    limits, gap_rows = _discovery_gap_rows(
        [current.counts_coverage for current in review.regions if region in (None, current.region)],
        language,
    )
    summary.extend(limits)
    return _discovery_summary_tail(
        item, heading, summary, [*rows, *gap_rows], rows[:2], language, page, project
    )


def _attack_internet_data_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    candidate_result=None,
):
    """Saved-fact-only 8.3. An open port and an IAM Allow are both hypotheses."""
    from drystone.facts.attack_paths import LinkStatus, LinkType, Mechanism, PathLink, search_paths
    from drystone.facts.exposure import exposure_fact
    from drystone.facts.iam.data_access_permissions import data_access_permissions
    from drystone.facts.internet_data import READ_ACTIONS, access_actions

    node_prefix = {"s3_bucket": "s3", "dynamodb_table": "dynamodb", "rds_cluster": "rds-cluster"}

    language = resolve_project_language(project.language)

    def t(key, **params):
        return engine_text(f"attack.internet.{key}", language, **params)

    def cited(body, origins):
        body = re.sub(
            r"(?<![\w@])[^\s|@]+@[^\s|@]+|(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)",
            lambda match: "redacted-" + sha256(match.group().encode()).hexdigest()[:12],
            body,
        )
        tokens = frozenset(_citation_footer(origins).split())
        return _FactRow(
            _safe_text(" | ".join((body, *sorted(tokens))), emitted=tokens), emitted=tokens
        )

    heading = f"8.3 | {get_item_title('8.3', language)}"
    snapshot = current_snapshot(directory)
    view = {}
    if snapshot is not None:
        view, _ = _verified_fact_view(directory, snapshot, EXPOSURE_SOURCES[EXPOSURE_ITEMS["2.1"]])
    fact = exposure_fact(EXPOSURE_ITEMS["2.1"], view, regions=project.regions)
    scope = {"account_id": project.account_id, "partition": project.partition}
    ec2 = current_linked_inventory(directory, EC2_KEY, **scope)
    authorizations = (
        current_full_collected_global_sources(directory, AUTHORIZATION_KEY, **scope)
        if any(source.status == "collected" for source in ec2.regions)
        else ()
    )
    roles = workload_roles(
        current_linked_inventory(directory, LAMBDA_KEY, **scope),
        ec2_inventory=ec2,
        authorization=authorizations,
        **scope,
    )
    observed = {
        row["instance_id"]: row
        for row in roles["records"]
        if row.get("assignment") == "observed" and "instance_id" in row
    }
    rows = []
    links = []
    starts = {}
    objectives = {}
    origins_by_link = {}
    store_sources = {}
    excluded = 0
    unmodelled = Counter()
    for observation in fact["rows"]:
        values = observation["values"]
        identifier = next(
            (
                values[key]
                for key in ("resource", "instance", "interface", "load_balancer", "api")
                if isinstance(values.get(key), str)
            ),
            None,
        )
        where = observation["region"]
        if (
            identifier is None
            or region not in (None, where)
            or resource_type not in (None, "public_entry")
            or (resources is not None and identifier not in resources)
            or identity is not None
        ):
            continue
        origins = tuple(
            Origin(view[ref][1], ref[0], ref[1])
            for ref in observation.get("evidence_keys", ())
            if ref in view
        )
        if values.get("exposure") != "effective" or not origins:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {identifier} | {t('boundary')}", origins))
            continue
        start = f"ec2:{identifier}"
        # Only compute entries can inherit an observed EC2 role; other entries
        # remain considered, with a specific missing-identity-link reason.
        try:
            from drystone.facts.attack_paths import StartKind, _check_node

            _check_node(start)
        except ValueError:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {t('unsafe')}", origins))
            continue
        starts[start] = StartKind.public_entry
        record = observed.get(identifier) if values.get("resource_kind") == "compute" else None
        if record is None:
            excluded += 1
            rows.append(cited(f"{t('no_path')} | {identifier} | {t('no_role')}", origins))
            continue
        role = f"role:{record['role_arn']}"
        role_origins = tuple(
            Origin(source["snapshot"], source["key"], source["region"])
            for source in (record, record.get("role_resolution", {}))
            if source.get("snapshot")
        )
        all_origins = (*origins, *role_origins)
        try:
            link = PathLink(
                type=LinkType.entry,
                source=start,
                target=role,
                mechanism=Mechanism.public_entry,
                evidence=tuple(sorted({source.key for source in all_origins})),
                status=LinkStatus.deduced,
                region=where,
            )
        except ValueError:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {t('unsafe')}", all_origins))
            continue
        links.append(link)
        origins_by_link[link] = all_origins
        rows.append(cited(f"{t('considered')} | {identifier} | {t('role_signal')}", all_origins))
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    inventory = data_store_inventory(regions, sources, next(iter(locations), None))
    declarations = read_logbook(directory).sensitivity_declarations()
    for store in inventory.stores:
        declaration = declarations.get((store.kind, store.region, store.resource))
        origins = tuple(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in store.sources
            if source.snapshot and source.entry
        )
        if declaration is None or declaration.sensitive != "yes":
            excluded += 1
            rows.append(
                cited(
                    f"{t('excluded')} | {store.kind} | {store.region} | "
                    f"{store.resource} | {t('undeclared')}",
                    origins,
                )
            )
            continue
        if store.kind not in READ_ACTIONS:
            unmodelled[store.kind] += 1
            excluded += 1
            rows.append(
                cited(
                    f"{t('excluded')} | {store.kind} | {store.region} | "
                    f"{store.resource} | {t('not_modelled')}",
                    origins,
                )
            )
            continue
        node = f"{node_prefix[store.kind]}:{store.resource}"
        try:
            from drystone.facts.attack_paths import ObjectiveKind, _check_node

            _check_node(node)
        except ValueError:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {store.kind} | {t('unsafe')}", origins))
            continue
        objectives[node] = ObjectiveKind.data_store
        store_sources[node] = (origins, declaration.note_seq)
        rows.append(
            cited(
                f"{t('considered')} | {store.kind} | {store.region} | "
                f"{store.resource} | logbook #{declaration.note_seq}",
                origins,
            )
        )
    if objectives and snapshot is not None and links:
        policy_view, unverified = _verified_fact_view(
            directory, snapshot, POLICY_ASSIGNMENT_EVIDENCE_KEYS
        )
        permissions = data_access_permissions(
            {key: entry for (key, where), (entry, _) in policy_view.items() if where == "global"},
            account_id=project.account_id,
            unverified_sources=unverified,
        )
        for assignment in permissions["assignments"]:
            if assignment.get("identity_kind") != "role":
                continue
            role = f"role:{assignment.get('identity_arn', '')}"
            if not any(link.target == role for link in links):
                continue
            for policy in permissions["matching_statements"]:
                origin = policy_view.get((policy["evidence_key"], "global"))
                if origin is None:
                    continue
                for statement in policy["statements"]:
                    if not any(
                        a.get("identity") == assignment["identity"]
                        and a.get("identity_kind") == "role"
                        for a in statement.get("assignees", ())
                    ):
                        continue
                    for store in inventory.stores:
                        node = f"{node_prefix.get(store.kind, 'unsupported')}:{store.resource}"
                        if node not in objectives:
                            continue
                        actions = access_actions(
                            store.kind, store.region, store.resource, statement, **scope
                        )
                        if not actions:
                            continue
                        try:
                            link = PathLink(
                                type=LinkType.data,
                                source=role,
                                target=node,
                                mechanism=Mechanism.store_read,
                                evidence=tuple(
                                    sorted(
                                        {
                                            policy["evidence_key"],
                                            *(source.key for source in store_sources[node][0]),
                                        }
                                    )
                                ),
                                status=LinkStatus.deduced,
                                api_actions=actions,
                                region=store.region if store.region != "unknown" else "global",
                            )
                        except ValueError:
                            continue
                        links.append(link)
                        origins_by_link[link] = (
                            Origin(origin[1], policy["evidence_key"], "global"),
                            *store_sources[node][0],
                        )
    coverage_gaps = Counter()
    for coverage in (inventory.scope, *inventory.coverage):
        if coverage.status not in ("collected", "collected_empty"):
            coverage_gaps[coverage.kind] += 1
            excluded += 1
            source = coverage.source
            origins = (
                (Origin(source.snapshot, source.entry.key, source.region),)
                if source.snapshot and source.entry
                else ()
            )
            rows.append(
                cited(
                    f"{t('excluded')} | {coverage.kind} | {t('gap')} ({coverage.status})", origins
                )
            )
    for gap in fact["coverage"]:
        if gap.get("unknown"):
            coverage_gaps["public_entry"] += 1
            excluded += 1
            rows.append(_FactRow(f"{t('excluded')} | {t('gap')}"))
    search = search_paths(links, starts=starts, objectives=objectives)
    if candidate_result is not None:
        candidate_result.append((search, origins_by_link))
    for path in search.paths:
        lines = [
            f"{path.path_id} | {path.start} -> {path.objective} | "
            f"{path.status} | {t('not_confirmable')}"
        ]
        origins = []
        for link in path.links:
            cited_origins = origins_by_link[link]
            origins.extend(cited_origins)
            note = (
                f" | logbook #{store_sources[link.target][1]}" if link.type == LinkType.data else ""
            )
            lines.append(
                f"{link.type} | {link.source} -> {link.target}{note} | "
                f"{link.mechanism} | {link.status} | {','.join(link.api_actions)} | "
                f"{link.region} {_citation_footer(cited_origins)}"
            )
        rows.append(cited("\n".join(lines), origins))
    if not search.paths:
        rows.append(
            _FactRow(
                f"{t('no_path')} | {t('basis', starts=len(starts), objectives=len(objectives))}"
            )
        )
    details = _pack_item_facts(item, rows, heading=heading)
    summary = [
        _FactRow(
            t(
                "summary",
                starts=len(starts),
                objectives=len(objectives),
                excluded=excluded,
                paths=len(search.paths),
                pages=1 + len(details),
            )
        ),
        _FactRow(t("limits", truncated=search.truncated, exhausted=search.exhausted)),
        _FactRow(
            t("gap")
            + ": "
            + (
                ", ".join(f"{kind}={count}" for kind, count in sorted(coverage_gaps.items()))
                or t("none")
            )
        ),
        _FactRow(
            t("not_modelled")
            + ": "
            + (
                ", ".join(f"{kind}={count}" for kind, count in sorted(unmodelled.items()))
                or t("none")
            )
        ),
        _FactRow(t("filters")),
        _FactRow(t("no_path") if not search.paths else t("candidates")),
    ]
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _attack_admin_signals(directory, project):
    """Saved 5.4 signals scoped to the identity's own IAM user, not an exploit test."""
    from drystone.facts.iam.administrative_permissions import (
        _assignment_statements,
        _SavedDocuments,
    )
    from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate

    snapshot = current_snapshot(directory)
    if snapshot is None:
        return [], None, {}
    view, unverified = _verified_fact_view(directory, snapshot, PERMISSIONS_LIMITS_EVIDENCE_KEYS)
    fact = run_fact(
        PRIVILEGE_CHANGE_FACT,
        get_phase("phase-5"),
        view,
        account_id=project.account_id,
        unverified_sources=unverified,
    )
    admin = run_fact(
        ADMINISTRATIVE_PERMISSIONS_FACT,
        get_phase("phase-5"),
        view,
        account_id=project.account_id,
        partition=project.partition,
        unverified_sources=unverified,
    )
    already_admin = {
        row.get("identity_arn") for row in admin["identities"] if row["administrative_grants"]
    }
    entries = {key: entry for (key, where), (entry, _) in view.items() if where == "global"}
    documents = (
        _SavedDocuments(entries, complete_scp_chain=False)
        if "iam/authorization_details" in entries
        else None
    )
    grouped = {}
    for assignment in fact["assignments"]:
        arn = assignment.get("identity_arn")
        if not assignment["signals"] or not isinstance(arn, str) or arn in already_admin:
            continue
        # No source identity from another account, or user name containing private text.
        if (
            not arn.startswith(
                (
                    f"arn:{project.partition}:iam::{project.account_id}:user/",
                    f"arn:{project.partition}:iam::{project.account_id}:role/",
                )
            )
            or "@" in arn
            or re.search(r"\d{1,3}(?:\.\d{1,3}){3}", arn)
        ):
            continue
        record = grouped.setdefault(arn, {"assignments": [], "keys": set()})
        record["assignments"].append(assignment)
        record["keys"].update(
            key
            for key in (
                assignment.get("assignment_evidence"),
                assignment.get("document", {}).get("evidence_key"),
            )
            if key in entries
        )
    result = []
    for arn, record in sorted(grouped.items()):
        policies = []
        complete = True
        for assignment in fact["assignments"]:
            if assignment.get("identity_arn") != arn:
                continue
            if documents is None:
                complete = False
                continue
            try:
                statements = _assignment_statements(assignment, documents, unverified)
            except (KeyError, ValueError, TypeError):
                statements = None
            if statements is None:
                complete = False
            else:
                policies.append({"Version": "2012-10-17", "Statement": statements})
                key = assignment.get("document", {}).get("evidence_key")
                if key in entries:
                    record["keys"].add(key)
        decision = None
        action = None
        boundary = next(
            (
                row
                for row in fact.get("permissions_boundaries", ())
                if row.get("identity_arn") == arn
            ),
            None,
        )
        kind = "Role" if ":role/" in arn else "User"
        for candidate in (f"iam:Put{kind}Policy", f"iam:Attach{kind}Policy"):
            status = evaluate(policies, candidate, arn, condition_mode=ConditionMode.POSTURE).status
            if status is DecisionStatus.ALLOW and boundary and boundary["attachment"] == "attached":
                if boundary["coverage"] != "readable":
                    status = DecisionStatus.UNKNOWN
                else:
                    limit_policy = {
                        "Version": "2012-10-17",
                        "Statement": documents.managed_statements(
                            boundary["policy_arn"], boundary["document"]["evidence_key"]
                        ),
                    }
                    status = evaluate(
                        [limit_policy], candidate, arn, condition_mode=ConditionMode.POSTURE
                    ).status
                    if status in (DecisionStatus.DENY, DecisionStatus.NOT_ALLOWED):
                        decision = "boundary"
                    key = boundary["document"]["evidence_key"]
                    if key in entries:
                        record["keys"].add(key)
            if status is DecisionStatus.ALLOW:
                action, decision = candidate, "deduced"
                break
            if status is DecisionStatus.UNKNOWN:
                decision = "unknown"
        # A Deny or a non-granting boundary breaks the link; missing bodies remain a limit.
        if action is None and not complete:
            decision = "unknown"
        result.append((arn, record["keys"], action, decision or "broken"))
    return result, fact, view


def _attack_assumption_links(directory, project):
    """Role-assumption candidates require both saved identity grant and saved role trust."""
    from drystone.facts.iam.administrative_permissions import (
        _assignment_statements,
        _SavedDocuments,
    )
    from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate
    from drystone.facts.iam.policy_assignments import policy_assignments

    snapshot = current_snapshot(directory)
    if snapshot is None:
        return []
    view, unverified = _verified_fact_view(
        directory, snapshot, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
    )
    fact = run_fact(
        ADMINISTRATIVE_PERMISSIONS_FACT,
        get_phase("phase-5"),
        view,
        account_id=project.account_id,
        partition=project.partition,
        unverified_sources=unverified,
    )
    auth = view.get(("iam/authorization_details", "global"))
    if not auth or not isinstance(auth[0].data, Mapping):
        return []
    entries = {key: entry for (key, where), (entry, _) in view.items() if where == "global"}
    documents = _SavedDocuments(entries, complete_scp_chain=False)
    assignments = policy_assignments(entries)["assignments"]
    targets = {
        row["identity_arn"]: row
        for row in fact["identities"]
        if row.get("administrative_grants")
        and row.get("identity_kind") == "role"
        and isinstance(row.get("identity_arn"), str)
    }
    role_data = {
        row.get("Arn"): row.get("AssumeRolePolicyDocument")
        for row in auth[0].data.get("RoleDetailList", ())
        if isinstance(row, Mapping)
    }
    rows = []
    for source in fact["identities"]:
        arn = source.get("identity_arn")
        if (
            not isinstance(arn, str)
            or "@" in arn
            or not arn.startswith(f"arn:{project.partition}:iam::{project.account_id}:")
            or source.get("administrative_grants")
        ):
            continue
        policies = []
        keys = {"iam/authorization_details"}
        incomplete = False
        for assignment in assignments:
            if assignment.get("identity_arn") != arn:
                continue
            try:
                statements = _assignment_statements(assignment, documents, unverified)
            except (KeyError, ValueError, TypeError):
                statements = None
            if statements is None:
                incomplete = True
                continue
            policies.append({"Version": "2012-10-17", "Statement": statements})
            key = assignment.get("document", {}).get("evidence_key")
            if key in entries:
                keys.add(key)
        for target in sorted(targets):
            if target == arn or "@" in target:
                continue
            decision = evaluate(
                policies, "sts:AssumeRole", target, condition_mode=ConditionMode.POSTURE
            ).status
            if decision is not DecisionStatus.ALLOW or incomplete:
                continue
            trust = role_data.get(target)
            if not isinstance(trust, (Mapping, str)):
                continue
            trust_decision = evaluate(
                [trust],
                "sts:AssumeRole",
                target,
                principal=arn,
                condition_mode=ConditionMode.POSTURE,
                implicit_resource=True,
            ).status
            if trust_decision is DecisionStatus.ALLOW:
                rows.append((arn, target, keys, "sts:AssumeRole"))
    return rows


def _attack_identity_admin_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    candidate_result=None,
):
    from drystone.facts.attack_paths import LinkStatus, PathLink, search_paths

    language = resolve_project_language(project.language)

    def t(key, **values):
        return engine_text(f"attack.identity_admin.{key}", language, **values)

    signals, fact, view = _attack_admin_signals(directory, project)
    rows = []
    links = []
    starts = {}
    origins_by_link = {}
    objective = "account:administration"
    objectives = {objective: "administration"}
    considered = excluded = 0
    for arn, keys, action, state in signals:
        if (
            region not in (None, "global")
            or resource_type not in (None, "identity")
            or (resources is not None and arn not in resources)
            or identity not in (None, arn)
        ):
            continue
        origins = [
            Origin(view[(key, "global")][1], key, "global")
            for key in sorted(keys)
            if (key, "global") in view
        ]
        citations = _citation_footer(origins).split()
        if not citations:
            excluded += 1
            continue
        if action:
            # Phase 5 does not evaluate effective permissions, boundaries, SCPs or
            # target trust. A saved Allow alone is never a verified escalation.
            link = PathLink(
                type="identity",
                source=arn,
                target=objective,
                mechanism="policy_escalation",
                evidence=tuple(sorted(keys)),
                status=LinkStatus.deduced,
                api_actions=(action,),
                region="global",
            )
            links.append(link)
            origins_by_link[link] = origins
            starts[arn] = "identity"
            considered += 1
        else:
            excluded += 1
            body = f"{t('excluded')} | {arn} | {t(state)}"
            rows.append(
                _FactRow(" | ".join([_safe_text(body), *citations]), emitted=frozenset(citations))
            )
    for arn, target, keys, action in _attack_assumption_links(directory, project):
        if (
            region not in (None, "global")
            or resource_type not in (None, "identity")
            or (resources is not None and arn not in resources)
            or identity not in (None, arn)
        ):
            continue
        snapshot = current_snapshot(directory)
        if snapshot is None:
            continue
        evidence, _ = _verified_fact_view(
            directory, snapshot, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
        )
        origins = [
            Origin(evidence[(key, "global")][1], key, "global")
            for key in sorted(keys)
            if (key, "global") in evidence
        ]
        citations = _citation_footer(origins).split()
        if not citations:
            continue
        link = PathLink(
            type="identity",
            source=arn,
            target=target,
            mechanism="role_assumption",
            evidence=tuple(sorted(keys)),
            status=LinkStatus.deduced,
            api_actions=(action,),
            region="global",
        )
        links.append(link)
        starts[arn] = "identity"
        objectives[target] = "administration"
        considered += 1
        origins_by_link[link] = origins
    search = search_paths(links, starts=starts, objectives=objectives)
    if candidate_result is not None:
        candidate_result.append((search, origins_by_link))
    for path in search.paths:
        for link in path.links:
            citations = _citation_footer(origins_by_link[link]).split()
            body = (
                f"{t('considered')} | {path.path_id} | "
                f"identity / {link.mechanism.value} | {link.source} | {link.target} | "
                f"{','.join(link.api_actions)} | {link.region} | {t('deduced')} | "
                f"confirmable={str(path.confirmable).lower()} | {t('unconfirmed')}"
            )
            rows.append(
                _FactRow(" | ".join([_safe_text(body), *citations]), emitted=frozenset(citations))
            )
    # The engine validates chains and enforces the shared cap and link limit.
    details = _pack_item_facts(
        item, rows or [_FactRow(t("no_rows"))], heading=f"8.4 | {get_item_title('8.4', language)}"
    )
    summary = [
        _FactRow(
            t(
                "summary",
                considered=considered,
                excluded=excluded,
                truncated=search.limit_cut + max(search.capped, considered - len(search.paths)),
            )
        ),
        _FactRow(t("limits")),
        _FactRow(t("filters")),
        *rows[:2],
    ]
    return _render_item_page(
        item,
        [summary, *details],
        page,
        project.account_id,
        heading=f"8.4 | {get_item_title('8.4', language)}",
        language=language,
    )


def _attack_trust_accounts(trust, partition, own_account):
    """Only saved explicit external accounts; never foreign identity names."""
    if not isinstance(trust, Mapping):
        return set()
    statements = trust.get("Statement", ())
    if isinstance(statements, Mapping):
        statements = (statements,)
    accounts = set()
    for statement in statements if isinstance(statements, (list, tuple)) else ():
        if not isinstance(statement, Mapping) or statement.get("Effect") != "Allow":
            continue
        principals = statement.get("Principal", {})
        principals = principals.get("AWS", ()) if isinstance(principals, Mapping) else ()
        if isinstance(principals, str):
            principals = (principals,)
        for principal in principals if isinstance(principals, (list, tuple)) else ():
            if not isinstance(principal, str):
                continue
            match = re.fullmatch(
                rf"(?:arn:{re.escape(partition)}:iam::)?([0-9]{{12}})(?::root)?",
                principal,
            )
            if match and match[1] != own_account:
                accounts.add(match[1])
    return accounts


def _attack_third_party_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    candidate_result=None,
):
    """8.6: saved cross-account sharing and role trust, never effective-access claims."""
    from drystone.facts.attack_paths import PathLink, _check_node, search_paths
    from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate

    language = resolve_project_language(project.language)

    def t(key, **params):
        return engine_text(f"attack.third_party.{key}", language, **params)

    def cited(body, origins):
        tokens = frozenset(_citation_footer(origins).split())
        return _FactRow(
            _safe_text(" | ".join((body, *sorted(tokens))), emitted=tokens), emitted=tokens
        )

    heading = f"8.6 | {get_item_title('8.6', language)}"
    rows = []
    links = []
    starts = {}
    objectives = {}
    origins_by_link = {}
    excluded = 0
    review = _shared_account_sources(directory, project)
    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    inventory = data_store_inventory(regions, sources, next(iter(locations), None))
    declarations = read_logbook(directory).sensitivity_declarations()
    sensitive = {
        (store.kind, store.region, store.resource): declaration.note_seq
        for store in inventory.stores
        if (declaration := declarations.get((store.kind, store.region, store.resource)))
        and declaration.sensitive == "yes"
    }
    for route in review.rows:
        if (
            not re.fullmatch(r"[0-9]{12}", route.account)
            or route.account == project.account_id
            or region not in (None, route.region)
            or resource_type not in (None, "external_account")
            or (resources is not None and route.account not in resources)
            or identity not in (None, route.account)
        ):
            continue
        start = f"ext-account:{route.account}"
        origins = tuple(
            Origin(source.snapshot, source.key, source.region)
            for source in route.sources
            if source.snapshot
        )
        if not origins:
            excluded += 1
            continue
        starts[start] = "external_account"
        note = sensitive.get((route.kind, route.region, route.resource))
        if note is None:
            note = sensitive.get((route.kind, "unknown", route.resource))
        if note is None or route.route == "replication":
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {start} | {t('not_sensitive')}", origins))
            continue
        # Analyzer and resource-policy observations are signals, not proof of effective
        # read access. Never promote an unverified grant to a confirmable link.
        prefix = {"s3_bucket": "s3", "dynamodb_table": "dynamodb"}.get(route.kind)
        if prefix is None:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {start} | {t('unsupported')}", origins))
            continue
        target = f"{prefix}:{route.resource}"
        try:
            _check_node(target)
            link = PathLink(
                type="data",
                source=start,
                target=target,
                mechanism="store_read",
                evidence=tuple(sorted({source.key for source in origins})),
                status="deduced",
                region=route.region,
                api_actions=("s3:GetObject",) if prefix == "s3" else ("dynamodb:GetItem",),
            )
        except ValueError:
            excluded += 1
            rows.append(cited(f"{t('excluded')} | {start} | {t('unsupported')}", origins))
            continue
        links.append(link)
        objectives[target] = "data_store"
        origins_by_link[link] = origins
        rows.append(cited(f"{t('considered')} | {start} | {target} | logbook #{note}", origins))

    snapshot = current_snapshot(directory)
    if snapshot is not None:
        view, unverified = _verified_fact_view(
            directory, snapshot, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
        )
        auth = view.get(("iam/authorization_details", "global"))
        if auth and isinstance(auth[0].data, Mapping):
            admin = run_fact(
                ADMINISTRATIVE_PERMISSIONS_FACT,
                get_phase("phase-5"),
                view,
                account_id=project.account_id,
                partition=project.partition,
                unverified_sources=unverified,
            )
            admin_roles = {
                row.get("identity_arn")
                for row in admin["identities"]
                if row.get("administrative_grants") and row.get("identity_kind") == "role"
            }
            for role in auth[0].data.get("RoleDetailList", ()):
                if not isinstance(role, Mapping):
                    continue
                arn = role.get("Arn")
                trust = role.get("AssumeRolePolicyDocument")
                if not isinstance(arn, str) or not isinstance(trust, (Mapping, str)):
                    continue
                for account in sorted(
                    _attack_trust_accounts(trust, project.partition, project.account_id)
                ):
                    if (
                        region not in (None, "global")
                        or resource_type not in (None, "external_account")
                        or (resources is not None and account not in resources)
                        or identity not in (None, account)
                    ):
                        continue
                    principal = f"arn:{project.partition}:iam::{account}:root"
                    decision = evaluate(
                        [trust],
                        "sts:AssumeRole",
                        arn,
                        principal=principal,
                        condition_mode=ConditionMode.POSTURE,
                        implicit_resource=True,
                    ).status
                    start = f"ext-account:{account}"
                    origins = (Origin(auth[1], "iam/authorization_details", "global"),)
                    starts[start] = "external_account"
                    if decision is not DecisionStatus.ALLOW or arn not in admin_roles:
                        excluded += 1
                        rows.append(
                            cited(f"{t('excluded')} | {start} | {t('trust_limit')}", origins)
                        )
                        continue
                    target = f"role:local-{sha256(arn.encode()).hexdigest()[:20]}"
                    try:
                        _check_node(target)
                        link = PathLink(
                            type="identity",
                            source=start,
                            target=target,
                            mechanism="role_assumption",
                            evidence=("iam/authorization_details",),
                            status="deduced",
                            api_actions=("sts:AssumeRole",),
                            region="global",
                        )
                    except ValueError:
                        excluded += 1
                        rows.append(
                            cited(f"{t('excluded')} | {start} | {t('unsupported')}", origins)
                        )
                        continue
                    links.append(link)
                    objectives[target] = "administration"
                    origins_by_link[link] = origins
                    rows.append(cited(f"{t('considered')} | {start} | {target}", origins))
    for coverage in review.coverage:
        if coverage.status not in ("collected", "collected_empty"):
            excluded += 1
            source = coverage.source
            origins = (
                (Origin(source.snapshot, source.key, source.region),) if source.snapshot else ()
            )
            rows.append(cited(f"{t('excluded')} | {t('gap')} ({coverage.status})", origins))
    search = search_paths(links, starts=starts, objectives=objectives)
    if candidate_result is not None:
        candidate_result.append((search, origins_by_link))
    for path in search.paths:
        for link in path.links:
            rows.append(
                cited(
                    f"{path.path_id} | {link.type} / {link.mechanism} | {link.source} -> "
                    f"{link.target} | {link.status} | {','.join(link.api_actions)} | "
                    f"{link.region} | confirmable={str(path.confirmable).lower()}",
                    origins_by_link[link],
                )
            )
    if not search.paths:
        rows.append(_FactRow(t("no_path", starts=len(starts), objectives=len(objectives))))
    details = _pack_item_facts(item, rows, heading=heading)
    summary = [
        _FactRow(
            t(
                "summary",
                starts=len(starts),
                objectives=len(objectives),
                excluded=excluded,
                paths=len(search.paths),
                truncated=search.truncated,
            )
        ),
        _FactRow(t("limits", exhausted=search.exhausted)),
        _FactRow(t("filters")),
        *rows[:2],
    ]
    if not search.paths:
        summary.append(_FactRow(t("no_path", starts=len(starts), objectives=len(objectives))))
    return _render_item_page(
        item,
        [summary, *details],
        page,
        project.account_id,
        heading=heading,
        language=language,
    )


def _attack_erasure_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    candidate_result=None,
):
    """8.7: scoped 5.9 signals; an IAM Allow is not effective access."""
    from drystone.facts.attack_paths import PathLink, search_paths
    from drystone.facts.iam.administrative_permissions import (
        _assignment_statements,
        _SavedDocuments,
    )
    from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate
    from drystone.facts.iam.security_control_permissions import _ACTIONS_BY_FAMILY

    language = resolve_project_language(project.language)

    def t(key, **values):
        return engine_text(f"attack.erasure.{key}", language, **values)

    snapshot = current_snapshot(directory)
    view = {}
    fact = {"assignments": []}
    unverified = ()
    if snapshot is not None:
        view, unverified = _verified_fact_view(
            directory, snapshot, PERMISSIONS_LIMITS_EVIDENCE_KEYS
        )
        fact = run_fact(
            SECURITY_CONTROL_PERMISSIONS_FACT,
            get_phase("phase-5"),
            view,
            account_id=project.account_id,
            unverified_sources=unverified,
        )
    entries = {key: entry for (key, where), (entry, _) in view.items() if where == "global"}
    documents = (
        _SavedDocuments(entries, complete_scp_chain=False)
        if "iam/authorization_details" in entries
        else None
    )
    grouped = defaultdict(list)
    for assignment in fact["assignments"]:
        arn = assignment.get("identity_arn")
        if (
            isinstance(arn, str)
            and arn.startswith(
                (
                    f"arn:{project.partition}:iam::{project.account_id}:user/",
                    f"arn:{project.partition}:iam::{project.account_id}:role/",
                )
            )
            and not re.search(r"@|\d{1,3}(?:\.\d{1,3}){3}", arn)
        ):
            grouped[arn].append(assignment)
    rows = []
    links = []
    starts = {}
    objectives = {}
    considered = excluded = 0
    origins_by_link = {}
    for arn, assignments in sorted(grouped.items()):
        if region not in (None, "global") or identity not in (None, arn):
            continue
        keys = {
            key
            for assignment in assignments
            for key in (
                assignment.get("assignment_evidence"),
                assignment.get("document", {}).get("evidence_key"),
            )
            if (key, "global") in view
        }
        origins = [Origin(view[(key, "global")][1], key, "global") for key in sorted(keys)]
        citations = _citation_footer(origins).split()
        if not citations:
            continue
        policies = []
        complete = documents is not None
        for assignment in assignments:
            try:
                statements = (
                    _assignment_statements(assignment, documents, unverified) if documents else None
                )
            except (KeyError, ValueError, TypeError):
                statements = None
            if statements is None:
                complete = False
            else:
                policies.append({"Version": "2012-10-17", "Statement": statements})
        boundary = next(
            (
                row
                for row in fact.get("permissions_boundaries", ())
                if row.get("identity_arn") == arn
            ),
            None,
        )
        for family, actions in _ACTIONS_BY_FAMILY.items():
            kind = "persistence" if family == "network" else "trace_erasure"
            if resource_type not in (None, kind, "security_control"):
                continue
            control = "network" if kind == "persistence" else family.split()[0]
            objective = f"control:{control}"
            if resources is not None and objective not in resources and arn not in resources:
                continue
            action = next(
                (
                    candidate
                    for candidate in actions
                    if complete
                    and evaluate(
                        policies, candidate, "*", condition_mode=ConditionMode.POSTURE
                    ).status
                    is DecisionStatus.ALLOW
                ),
                None,
            )
            if action and boundary and boundary.get("attachment") == "attached":
                # An unresolved boundary is a gap, never evidence of a usable link.
                action = None
            if action:
                link = PathLink(
                    type="identity",
                    source=arn,
                    target=objective,
                    mechanism="policy_escalation",
                    evidence=tuple(sorted(keys)),
                    status="deduced",
                    api_actions=(action,),
                    region="global",
                )
                links.append(link)
                origins_by_link[link] = origins
                starts[arn] = "identity"
                objectives[objective] = kind
                considered += 1
            else:
                excluded += 1
                body = f"{t('excluded')} | {arn} | {objective} | {t('gap')}"
                rows.append(
                    _FactRow(
                        " | ".join([_safe_text(body), *citations]), emitted=frozenset(citations)
                    )
                )
    search = search_paths(links, starts=starts, objectives=objectives)
    if candidate_result is not None:
        candidate_result.append((search, origins_by_link))
    for path in search.paths:
        for link in path.links:
            citations = _citation_footer(origins_by_link[link]).split()
            body = (
                f"{t('considered')} | {link.source} | {link.target} | "
                f"identity / policy_escalation | {','.join(link.api_actions)} | {link.region} | "
                f"{t('deduced')} | confirmable={str(path.confirmable).lower()}"
            )
            rows.append(
                _FactRow(" | ".join([_safe_text(body), *citations]), emitted=frozenset(citations))
            )
    heading = f"8.7 | {get_item_title('8.7', language)}"
    details = _pack_item_facts(item, rows or [_FactRow(t("empty"))], heading=heading)
    summary = [
        _FactRow(
            t(
                "summary",
                considered=considered,
                excluded=excluded,
                truncated=search.limit_cut + max(search.capped, considered - len(search.paths)),
            )
        ),
        _FactRow(t("limits")),
        _FactRow(t("filters")),
        *rows[:2],
    ]
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _attack_component_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    candidate_result=None,
):
    """8.5: hypothetical component compromise; saved role and network edges only."""
    from drystone.facts.attack_paths import Mechanism, PathLink, PathSearch, search_paths
    from drystone.facts.network_paths import EVIDENCE_KEYS as PATH_KEYS
    from drystone.facts.network_paths import network_path

    language = resolve_project_language(project.language)

    def t(label, **values):
        return engine_text(f"attack.component.{label}", language, **values)

    scope = {"account_id": project.account_id, "partition": project.partition}
    snapshot = current_snapshot(directory)
    if snapshot is None:
        view = {}
    else:
        view, _ = _verified_fact_view(
            directory, snapshot, (*PATH_KEYS, *ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS)
        )
    admin_view = {
        key: value
        for key, value in view.items()
        if key[0] in ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
    }
    admin = (
        run_fact(
            ADMINISTRATIVE_PERMISSIONS_FACT,
            get_phase("phase-5"),
            admin_view,
            **scope,
            unverified_sources=frozenset(),
        )
        if snapshot is not None
        else {"identities": []}
    )
    objectives = {
        row["identity_arn"]: "administration"
        for row in admin["identities"]
        if row.get("administrative_grants")
        and isinstance(row.get("identity_arn"), str)
        and row["identity_arn"].startswith(
            f"arn:{project.partition}:iam::{project.account_id}:role/"
        )
    }
    lambda_inventory = current_linked_inventory(directory, LAMBDA_KEY, **scope)
    ec2_inventory = current_linked_inventory(directory, EC2_KEY, **scope)
    tasks, _ = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
    definitions, _ = current_full_regional_sources(directory, ECS_DEFINITIONS_KEY, **scope)
    authorization = current_full_collected_global_sources(directory, AUTHORIZATION_KEY, **scope)
    roles = run_fact(
        WORKLOAD_ROLES_FACT,
        get_phase("phase-5"),
        {},
        **scope,
        linked_inventory=lambda_inventory,
        linked_ec2_inventory=ec2_inventory,
        workload_authorization=authorization,
        ecs_task_sources=tasks,
        ecs_definition_sources=definitions,
    )
    observations = []
    starts = {}
    exclusions = []
    for row in (*roles["records"], *roles["ecs_records"]):
        identifier = row.get("function_arn") or row.get("instance_id") or row.get("task_arn")
        where = row.get("region")
        if not isinstance(identifier, str) or not isinstance(where, str):
            continue
        role = row.get("role_arn") or row.get("override_role_arn") or row.get("definition_role_arn")
        role_ok = (
            isinstance(role, str)
            and role.startswith(f"arn:{project.partition}:iam::{project.account_id}:role/")
            and (
                row.get("assignment") == "observed"
                or (row.get("role_type") == "task_role" and row.get("status") == "configured")
            )
        )
        # Validate before any untrusted identifier reaches a saved path or a rendered row.
        try:
            PathLink(
                type="network",
                source=f"component:{identifier}",
                target="component:probe",
                mechanism="network_reach",
                evidence=("ec2/network_interfaces",),
                status="verified",
                region=where,
            )
        except ValueError:
            continue
        # Workload inventories are linked to the inventory snapshot, not the full view.
        cited = (
            (
                (Origin(row["snapshot"], row["key"], where),)
                + tuple(
                    Origin(source["snapshot"], source["key"], source["region"])
                    for source in row.get("sources", {}).values()
                    if isinstance(source, Mapping)
                    and all(field in source for field in ("snapshot", "key", "region"))
                )
            )
            if row.get("snapshot")
            else ()
        )
        if not cited:
            continue
        source = view.get(("ec2/network_interfaces", where))
        interfaces = records(source[0].data) if source else None
        attached = bool(
            interfaces
            and any(
                isinstance(eni.get("Attachment"), Mapping)
                and eni["Attachment"].get("InstanceId") == identifier
                for eni in interfaces
            )
        )
        if attached:
            cited = (*cited, Origin(source[1], "ec2/network_interfaces", where))
        if not role_ok and not attached:
            exclusions.append((identifier, where, t("no_role"), cited))
            continue
        observations.append((identifier, where, role if role_ok else None, cited))
    # The source classification is deliberately distinct from internet exposure.
    exposed = set()
    if snapshot is not None:
        from drystone.facts.exposure import exposure_fact

        exposure_view, _ = _verified_fact_view(
            directory, snapshot, EXPOSURE_SOURCES[EXPOSURE_ITEMS["2.1"]]
        )
        exposure = exposure_fact(EXPOSURE_ITEMS["2.1"], exposure_view, regions=project.regions)
        exposed = {
            (row["values"].get("resource"), row["region"])
            for row in exposure["rows"]
            if row["values"].get("exposure") == "effective"
        }
    links = []
    origins = {}
    for identifier, where, role, cited in observations:
        kind = "exposed_component" if (identifier, where) in exposed else "assumed_compromise"
        selected_start = (
            region in (None, where)
            and resource_type in (None, kind)
            and (resources is None or identifier in resources)
            and identity in (None, role)
        )
        node = f"component:{identifier}"
        try:
            # Validate untrusted identifiers before including them in a path or output.
            if role:
                link = PathLink(
                    type="identity",
                    source=node,
                    target=role,
                    mechanism=Mechanism.attached_role,
                    evidence=tuple(
                        sorted(
                            {origin.key for origin in cited}
                            | (
                                {AUTHORIZATION_KEY}
                                if authorization and identifier.startswith("i-")
                                else set()
                            )
                        )
                    ),
                    # A binding does not establish access after hypothetical compromise.
                    status="deduced",
                    api_actions=(),
                    region=where,
                )
                links.append(link)
                origins[link] = (
                    *cited,
                    *(
                        Origin(value[1], AUTHORIZATION_KEY, "global")
                        for value in authorization[:1]
                        if identifier.startswith("i-")
                    ),
                )
        except ValueError:
            continue
        if selected_start:
            starts[node] = kind
    # Evaluate network reach between observed components using the phase-3 calculator.
    network_entries = [entry for (key, _), (entry, _) in view.items() if key in PATH_KEYS]
    network_unknown = 0
    for source_id, source_region, _, _ in observations:
        start = f"component:{source_id}"
        if start not in starts:
            continue
        for target_id, target_region, _, _ in observations:
            if source_id == target_id or source_region != target_region:
                continue
            try:
                verdict = network_path(network_entries, source_id, target_id)
            except (ValueError, KeyError, TypeError):
                continue
            if verdict.get("status") != "calculated" or verdict.get("verdict") != "reachable":
                network_unknown += verdict.get("verdict") != "unreachable"
                continue
            refs = verdict.get("evidence_keys", ())
            if not refs or any((r["key"], r["region"]) not in view for r in refs):
                network_unknown += 1
                continue
            try:
                link = PathLink(
                    type="network",
                    source=start,
                    target=f"component:{target_id}",
                    mechanism="network_reach",
                    evidence=tuple(sorted({r["key"] for r in refs})),
                    status="verified",
                    api_actions=(),
                    region=source_region,
                )
            except ValueError:
                continue
            links.append(link)
            origins[link] = tuple(
                Origin(view[(r["key"], r["region"])][1], r["key"], r["region"])
                for r in refs
                if (r["key"], r["region"]) in view
            )
    # The phase-7 store review supplies direct read signals; a network route alone
    # never proves access to data inside a store.
    regions, store_sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    store_inventory = data_store_inventory(regions, store_sources, next(iter(locations), None))
    declarations = read_logbook(directory).sensitivity_declarations()
    sensitive = [
        store
        for store in store_inventory.stores
        if (decl := declarations.get(data_routes.store_key(store))) and decl.is_sensitive
    ]
    undeclared = [store for store in store_inventory.stores if store not in sensitive]
    store_gaps = 0
    guarded_routes = 0
    declaration_refs = {}
    if sensitive:
        changes, iam, _ = _workload_code_change_review(directory, project)
        saved = _data_access_sources(directory, project)
        review = data_routes.store_access_routes(
            sensitive, iam, saved["data_access_sources"], {}, changes, **scope
        )
        store_gaps = len(review.gaps)
        for store in sensitive:
            key = data_routes.store_key(store)
            destination = f"store:{store.kind}/{store.region}/{store.resource}"
            for signal in review.routes[key]:
                if signal.route != "direct":
                    continue
                if signal.guarded:
                    guarded_routes += 1
                    continue
                for role in {role for _, _, role, _ in observations if role}:
                    if not data_routes.identity_matches(role, signal.identity, review.identities):
                        continue
                    citations = (*signal.origins, *data_routes.capture_origins(*store.sources))
                    if not citations:
                        continue
                    try:
                        link = PathLink(
                            type="data",
                            source=role,
                            target=destination,
                            mechanism="store_read",
                            evidence=tuple(sorted({origin.key for origin in citations})),
                            status="verified",
                            api_actions=(signal.action,),
                            region=store.region if store.region != "unknown" else "global",
                        )
                    except ValueError:
                        continue
                    objectives[destination] = "data_store"
                    declaration_refs[destination] = declarations[key].note_seq
                    links.append(link)
                    origins[link] = citations
    # The engine stops at an objective. Search the two objective classes independently
    # so an administrative role can also be the step before a sensitive store.
    searches = [
        search_paths(links, starts=starts, objectives=selected)
        for kind in ("administration", "data_store")
        if (selected := {node: value for node, value in objectives.items() if value == kind})
    ]
    result = PathSearch(
        paths=tuple(path for search in searches for path in search.paths),
        capped=sum(search.capped for search in searches),
        limit_cut=sum(search.limit_cut for search in searches),
        exhausted=any(search.exhausted for search in searches),
    )
    if candidate_result is not None:
        candidate_result.append((result, origins))
    detail = []
    for identifier, where, role, cited in observations:
        node = f"component:{identifier}"
        if node not in starts:
            continue
        tokens = _citation_footer(cited).split()
        detail.append(
            _FactRow(
                " | ".join(
                    [
                        _safe_text(
                            f"{t('considered')} | {starts[node]} | {where} | {identifier} | "
                            f"{t('role_observed') if role else t('network_observed')}"
                        ),
                        *tokens,
                    ]
                ),
                emitted=frozenset(tokens),
            )
        )
    for objective, objective_kind in sorted(objectives.items()):
        if objective_kind == "administration":
            citations = (
                (Origin(admin_view[(AUTHORIZATION_KEY, "global")][1], AUTHORIZATION_KEY, "global"),)
                if (AUTHORIZATION_KEY, "global") in admin_view
                else ()
            )
        else:
            citations = origins[next(link for link in links if link.target == objective)]
        tokens = _citation_footer(citations).split()
        detail.append(
            _FactRow(
                " | ".join(
                    [
                        _safe_text(
                            f"{t('considered')} | {objective_kind} | {objective}"
                            + (
                                f" | logbook #{declaration_refs[objective]}"
                                if objective in declaration_refs
                                else ""
                            )
                        ),
                        *tokens,
                    ]
                ),
                emitted=frozenset(tokens),
            )
        )
    for store in undeclared:
        citation = data_routes.capture_origins(*store.sources)
        tokens = _citation_footer(citation).split()
        candidate = f"store:{store.kind}/{store.region}/{store.resource}"
        try:
            PathLink(
                type="data",
                source="component:probe",
                target=candidate,
                mechanism="store_read",
                evidence=("inventory/regions",),
                status="verified",
                region="global",
            )
        except ValueError:
            candidate = f"store:{store.kind}/{store.region}/withheld"
        detail.append(
            _FactRow(
                " | ".join(
                    [_safe_text(f"{t('excluded')} | {candidate} | {t('undeclared')}"), *tokens]
                ),
                emitted=frozenset(tokens),
            )
        )
    for start in sorted(starts):
        if not any(path.start == start for path in result.paths):
            cited = next(
                (
                    citations
                    for identifier, _, _, citations in observations
                    if f"component:{identifier}" == start
                ),
                (),
            )
            tokens = _citation_footer(cited).split()
            detail.append(
                _FactRow(
                    " | ".join(
                        [_safe_text(f"{t('excluded')} | {start} | {t('no_path')}"), *tokens]
                    ),
                    emitted=frozenset(tokens),
                )
            )
    for path in result.paths:
        cited = tuple(origin for link in path.links for origin in origins[link])
        tokens = _citation_footer(cited).split()
        detail.append(
            _FactRow(
                " | ".join(
                    [
                        _safe_text(
                            f"{path.path_id} | {path.start_kind.value} | "
                            f"{path.start} -> {path.objective} | "
                            f"{path.status.value} | confirmable={str(path.confirmable).lower()}"
                        ),
                        *tokens,
                    ]
                ),
                emitted=frozenset(tokens),
            )
        )
        for link in path.links:
            tokens = _citation_footer(origins[link]).split()
            detail.append(
                _FactRow(
                    " | ".join(
                        [
                            _safe_text(
                                f"{link.type.value} | {link.source} -> {link.target} | "
                                f"{link.mechanism.value} | {link.status.value} | {link.region} | "
                                f"actions={','.join(link.api_actions) or 'none'}"
                            ),
                            *tokens,
                        ]
                    ),
                    emitted=frozenset(tokens),
                )
            )
    if not result.paths:
        detail.append(_FactRow(t("no_path")))
    visible_exclusions = [
        (identifier, where, reason, citations)
        for identifier, where, reason, citations in exclusions
        if region in (None, where)
        and resource_type in (None, "assumed_compromise")
        and (resources is None or identifier in resources)
        and identity is None
    ]
    for identifier, where, reason, citations in visible_exclusions:
        tokens = _citation_footer(citations).split()
        detail.append(
            _FactRow(
                " | ".join(
                    [_safe_text(f"{t('excluded')} | {identifier} | {where} | {reason}"), *tokens]
                ),
                emitted=frozenset(tokens),
            )
        )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    pages = _pack_item_facts(item, detail, heading=heading)
    summary = [
        _FactRow(
            t(
                "summary",
                starts=len(starts),
                objectives=len(objectives),
                candidates=len(result.paths),
                excluded=len(visible_exclusions)
                + len(undeclared)
                + sum(not any(path.start == start for path in result.paths) for start in starts),
                truncated=result.truncated,
                pages=1 + len(pages),
            )
        ),
        _FactRow(t("limits", exhausted=str(result.exhausted).lower())),
        _FactRow(
            t(
                "coverage",
                admin=len(admin.get("coverage_gaps", ())),
                workloads=sum(
                    row.get("status") not in (None, "collected", "collected_empty")
                    for row in roles["records"]
                    if "status" in row
                ),
                network=network_unknown,
                guarded=guarded_routes,
                stores=store_gaps
                + sum(
                    row.status not in ("collected", "collected_empty")
                    for row in store_inventory.coverage
                ),
            )
        ),
        _FactRow(t("filters")),
    ]
    return _render_item_page(
        item, [summary, *pages], page, project.account_id, heading=heading, language=language
    )


def _attack_candidates(
    directory, item, project, *, region=None, resource_type=None, resources=None, identity=None
):
    """Return the typed search and cited origins used by a phase-eight path page.

    The page and the structured view share one calculation; no account calls occur.
    """
    handlers = {
        "8.3": _attack_internet_data_pages,
        "8.4": _attack_identity_admin_pages,
        "8.5": _attack_component_pages,
        "8.6": _attack_third_party_pages,
        "8.7": _attack_erasure_pages,
    }
    result = []
    handlers[item.id](
        directory,
        item,
        project,
        1,
        region=region,
        resource_type=resource_type,
        resources=resources,
        identity=identity,
        candidate_result=result,
    )
    return result[0]


def _attack_manual_supported(directory, judgement):
    """Reject stale or historically unvalidated manual assertions in every consumer."""
    from drystone.logbook.store import LogbookError, _normalize_manual_path

    try:
        return _normalize_manual_path(directory, judgement) == judgement
    except LogbookError:
        return False


def _attack_validation_pages(
    directory, item, project, page, *, region, resource_type, resources, identity
):
    """8.8: compare auditor judgement with current cited, typed candidate links."""
    from drystone.facts.attack_paths import LinkStatus
    from drystone.logbook.models import LegacyAttackPath

    language = resolve_project_language(project.language)

    def t(key, **params):
        return engine_text(f"attack.validation.{key}", language, **params)

    results = [
        _attack_candidates(directory, candidate, project)
        for candidate in get_phase("phase-8").items
        if candidate.id in ("8.3", "8.4", "8.5", "8.6", "8.7")
    ]
    generated = {}
    for search, origins in results:
        for path in search.paths:
            generated[path.path_id] = (path, origins)
    saved = read_logbook(directory).by_type("attack_path")
    judgements = {
        row.entry.path_id: row.entry
        for row in saved
        if row.entry.path_id and not isinstance(row.entry, LegacyAttackPath)
    }
    rows = []
    considered = excluded = 0
    for identifier, (path, origins) in sorted(generated.items()):
        if (
            (region is not None and not any(link.region == region for link in path.links))
            or (resource_type is not None and resource_type != path.objective_kind)
            or (resources is not None and identifier not in resources)
            or (identity is not None and identity != path.start)
        ):
            excluded += 1
            continue
        considered += 1
        citations = tuple(origin for link in path.links for origin in origins[link])
        fingerprint = sha256(
            "|".join(
                sorted(f"{origin.snapshot}/{origin.key}@{origin.region}" for origin in citations)
            ).encode()
        ).hexdigest()
        judgement = judgements.get(identifier)
        if judgement is not None and judgement.manual_links:
            judgement = None  # Never label a generated chain with a different manual chain.
        stale = judgement is not None and judgement.evidence_fingerprint not in (None, fingerprint)
        state = judgement.state if judgement is not None else "considered"
        if state == "confirmed" and (stale or not path.confirmable):
            state = "to_revalidate" if stale else "not_confirmable"
        rows.append(
            _FactRow(
                f"{identifier} | {path.start} -> {path.objective} | "
                f"{t('state')}: {t(state)} | "
                f"{t('confirmable')}: {str(path.confirmable).lower()} | "
                f"fingerprint={fingerprint}"
            )
        )
        for number, link in enumerate(path.links, 1):
            tokens = frozenset(_citation_footer(origins[link]).split())
            rows.append(
                _FactRow(
                    _safe_text(
                        f"{number} | {link.type} / {link.mechanism} | "
                        f"{link.source} -> {link.target} | {link.status} | "
                        f"{','.join(link.api_actions)} | {link.region}",
                        emitted=tokens,
                    ),
                    footer="".join(f"\n{token}" for token in sorted(tokens)),
                    emitted=tokens,
                )
            )
    # Manually proposed chains are never silently treated as generated findings.
    for identifier, judgement in sorted(judgements.items()):
        if not judgement.manual_links:
            continue
        links = judgement.manual_links
        if not _attack_manual_supported(directory, judgement):
            links = tuple(link.model_copy(update={"status": LinkStatus.deduced}) for link in links)
        if (
            (region is not None and not any(link.region == region for link in links))
            or (resource_type is not None and resource_type != "manual")
            or (resources is not None and identifier not in resources)
            or (identity is not None and identity != links[0].source)
        ):
            excluded += 1
            continue
        considered += 1
        snapshot = current_snapshot(directory)
        cited = []
        for link in links:
            origins = []
            for key in link.evidence:
                current = snapshot.get((key, link.region)) if snapshot is not None else None
                if current is not None:
                    origins.append(Origin(current[1], key, link.region))
            cited.extend(origins)
            tokens = frozenset(_citation_footer(origins).split())
            rows.append(
                _FactRow(
                    _safe_text(
                        f"{identifier} | {link.type} / {link.mechanism} | "
                        f"{link.source} -> {link.target} | {link.status} | "
                        f"{link.region}",
                        emitted=tokens,
                    ),
                    footer="".join(f"\n{token}" for token in sorted(tokens)),
                    emitted=tokens,
                )
            )
        fingerprint = sha256(
            "|".join(
                sorted(f"{origin.snapshot}/{origin.key}@{origin.region}" for origin in cited)
            ).encode()
        ).hexdigest()
        stale = judgement.evidence_fingerprint not in (None, fingerprint) or len(cited) != sum(
            len(link.evidence) for link in links
        )
        valid = _attack_manual_supported(directory, judgement)
        state = "not_confirmable" if not valid else "to_revalidate" if stale else judgement.state
        rows.append(
            _FactRow(f"{identifier} | {t('state')}: {t(state)} | fingerprint={fingerprint}")
        )
    for record in saved:
        legacy = record.entry
        if not isinstance(legacy, LegacyAttackPath):
            continue
        if (
            (region is not None and not any(link.region == region for link in legacy.manual_links))
            or (resource_type is not None and resource_type != "manual")
            or (resources is not None and legacy.path_id not in resources)
            or (
                identity is not None
                and not any(link.source == identity for link in legacy.manual_links)
            )
        ):
            excluded += 1
            continue
        considered += 1
        from drystone.privacy.redact import Redactor

        redactor = Redactor()
        rows.append(
            _FactRow(
                _safe_text(
                    f"{legacy.path_id or legacy.id} | {t('legacy')} | "
                    f"{redactor.redact(legacy.text)} | {redactor.redact(legacy.reason)}"
                )
            )
        )
    summary = [
        _FactRow(
            t(
                "summary",
                considered=considered,
                excluded=excluded,
                truncated=sum(search.truncated for search, _ in results),
            )
        ),
        _FactRow(t("limits")),
        _FactRow(t("filters")),
    ]
    detail = _pack_item_facts(item, rows, heading=f"8.8 | {get_item_title('8.8', language)}")
    return _render_item_page(
        item,
        [summary, *detail],
        page,
        project.account_id,
        heading=f"8.8 | {get_item_title('8.8', language)}",
        language=language,
    )


def _attack_detectability_pages(directory, item, project, page, *, region, resources):
    """9.10: saved, current, auditor-confirmed links only; no account operations."""
    from drystone.facts.attack_paths import LinkStatus

    language = resolve_project_language(project.language)

    def t(key, **params):
        return engine_text(f"attack.detect.{key}", language, **params)

    heading = f"{item.id} | {get_item_title(item.id, language)}"
    view = read_logbook(directory)
    if phase_lifecycle_status("phase-8", view) is not PhaseStatus.closed:
        return _wrapped(_FACT_SOURCE, engine_text("phase9.pending.item", language))
    snapshot = current_snapshot(directory)
    searches = [
        _attack_candidates(directory, candidate, project)
        for candidate in get_phase("phase-8").items
        if candidate.id in ("8.3", "8.4", "8.5", "8.6", "8.7")
    ]
    generated = {
        path.path_id: (path.links, origins) for search, origins in searches for path in search.paths
    }
    truncated = sum(search.truncated for search, _ in searches)
    exhausted = sum(search.exhausted for search, _ in searches)
    trails_regions, _outside, trail_sources = _trail_review_sources(directory, project)
    trails = trail_log.trail_review(trails_regions, trail_sources)
    alert_sources, scope, confirmed = _detection_sources(directory, project, alert_chain.CHAIN_KEYS)
    alarms = alert_chain.alert_chains(
        alert_sources,
        scope,
        account_id=project.account_id,
        partition=project.partition,
        confirmed=confirmed,
    )
    rows = []
    considered = excluded = stale = confirmed_total = 0
    from drystone.logbook.models import LegacyAttackPath

    for record in view.by_type("attack_path"):
        judgement = record.entry
        if (
            isinstance(judgement, LegacyAttackPath)
            or judgement.state != "confirmed"
            or not judgement.path_id
        ):
            excluded += 1
            continue
        confirmed_total += 1
        if judgement.manual_links:
            if not _attack_manual_supported(directory, judgement):
                stale += 1
                continue
            links = judgement.manual_links
            origins = {
                link: tuple(
                    Origin(snapshot[(key, link.region)][1], key, link.region)
                    for key in link.evidence
                    if snapshot is not None and (key, link.region) in snapshot
                )
                for link in links
            }
        elif judgement.path_id in generated:
            links, origins = generated[judgement.path_id]
        else:
            excluded += 1
            continue
        fingerprint = sha256(
            "|".join(
                sorted(
                    f"{origin.snapshot}/{origin.key}@{origin.region}"
                    for link in links
                    for origin in origins[link]
                )
            ).encode()
        ).hexdigest()
        if fingerprint != judgement.evidence_fingerprint or any(
            link.status != LinkStatus.verified or len(origins[link]) != len(link.evidence)
            for link in links
        ):
            stale += 1
            continue
        if (region is not None and not any(link.region == region for link in links)) or (
            resources is not None and judgement.path_id not in resources
        ):
            excluded += 1
            continue
        considered += 1
        rows.append(_FactRow(t("path", path=judgement.path_id, links=len(links))))
        for number, link in enumerate(links, 1):
            tokens = frozenset(_citation_footer(origins[link]).split())
            for action in link.api_actions or (None,):
                # Saved selectors only establish management-event coverage; data-event
                # resource selectors and actual delivery are not verified here.
                candidates = [
                    trail
                    for trail in trails.trails
                    if trail.state == "logging"
                    and trail.management == "yes"
                    and trail.scope in ("multi", "organization", "single")
                    and (trail.scope != "single" or trail.home_region == link.region)
                    and (trail.scope == "single" or link.region in trails_regions)
                    and action is not None
                    and link.region != "global"
                    and action.partition(":")[2]
                    not in {
                        "GetObject",
                        "PutObject",
                        "DeleteObject",
                        "GetItem",
                        "PutItem",
                        "DeleteItem",
                    }
                    and action.partition(":")[0].lower() + ".amazonaws.com"
                    not in trail.excluded_sources
                ]
                logged = t("potential") if candidates else t("unknown")
                event = action.partition(":")[2] if action else ""
                matching = [
                    chain
                    for chain in alarms.chains
                    if chain.region == link.region
                    and event in chain.events
                    and chain.reaches_confirmed
                ]
                notification = t("potential") if matching else t("unknown")
                evidence = (
                    tuple(origins[link])
                    + tuple(
                        Origin(source.snapshot, source.entry.key, source.region)
                        for trail in candidates
                        for source in trail.sources
                        if source.snapshot and source.entry
                    )
                    + tuple(
                        Origin(source.snapshot, source.entry.key, source.region)
                        for chain in matching
                        for source in chain.sources.values()
                        if source.snapshot and source.entry
                    )
                )
                cited = frozenset(_citation_footer(evidence).split()) | tokens
                rows.append(
                    _FactRow(
                        _safe_text(
                            t(
                                "link",
                                number=number,
                                kind=link.type,
                                source=link.source,
                                target=link.target,
                                action=action or t("no_action"),
                                region=link.region,
                                logged=logged,
                                notification=notification,
                            ),
                            emitted=cited,
                        ),
                        footer="".join(f"\n{token}" for token in sorted(cited)),
                        emitted=cited,
                    )
                )
    summary = [
        _FactRow(
            t(
                "summary",
                considered=considered,
                excluded=excluded,
                stale=stale,
                truncated=truncated,
                exhausted=exhausted,
            )
        ),
        _FactRow(t("filters")),
        _FactRow(t("limits")),
    ]
    if not considered:
        summary.append(_FactRow(t("none") if confirmed_total == 0 else t("no_current")))
    pages = _pack_item_facts(item, rows, heading=heading, compact=True) if rows else []
    if pages:
        summary.append(_FactRow(t("pages", count=len(pages) + 1)))
    return _render_item_page(
        item, [summary, *pages], page, project.account_id, heading=heading, language=language
    )


def _attack_minimum_cut_pages(
    directory, item, project, page, *, region, resource_type, resources, identity
):
    """8.9: greedy link cut of current, all-verified auditor-confirmed paths only."""
    from drystone.facts.attack_paths import LinkStatus

    language = resolve_project_language(project.language)

    def t(key, **params):
        return engine_text(f"attack.cut.{key}", language, **params)

    searches = [
        _attack_candidates(directory, candidate, project)
        for candidate in get_phase("phase-8").items
        if candidate.id in ("8.3", "8.4", "8.5", "8.6", "8.7")
    ]
    generated = {
        path.path_id: (path.links, origins) for search, origins in searches for path in search.paths
    }
    snapshot = current_snapshot(directory)
    eligible = {}
    excluded = 0
    from drystone.logbook.models import LegacyAttackPath

    for record in read_logbook(directory).by_type("attack_path"):
        judgement = record.entry
        if (
            isinstance(judgement, LegacyAttackPath)
            or judgement.state != "confirmed"
            or not judgement.path_id
        ):
            excluded += 1
            continue
        identifier = judgement.path_id
        if judgement.manual_links:
            if not _attack_manual_supported(directory, judgement):
                excluded += 1
                continue
            links = judgement.manual_links
            origins = {}
            for link in links:
                cited = []
                for key in link.evidence:
                    current = snapshot.get((key, link.region)) if snapshot is not None else None
                    if current is not None:
                        cited.append(Origin(current[1], key, link.region))
                origins[link] = tuple(cited)
        elif identifier in generated:
            links, origins = generated[identifier]
        else:
            excluded += 1
            continue
        if any(
            link.status != LinkStatus.verified or len(origins[link]) != len(link.evidence)
            for link in links
        ):
            excluded += 1
            continue
        fingerprint = sha256(
            "|".join(
                sorted(
                    f"{origin.snapshot}/{origin.key}@{origin.region}"
                    for link in links
                    for origin in origins[link]
                )
            ).encode()
        ).hexdigest()
        if fingerprint != judgement.evidence_fingerprint:
            excluded += 1
            continue
        if (
            (region is not None and not any(link.region == region for link in links))
            or (
                resource_type is not None
                and resource_type != ("manual" if judgement.manual_links else "generated")
            )
            or (resources is not None and identifier not in resources)
            or (identity is not None and identity != links[0].source)
        ):
            excluded += 1
            continue
        eligible[identifier] = (links, origins)

    # One verified link suffices to interrupt each chain. Greedy set cover chooses
    # the link present in the most as-yet-uncovered confirmed paths; no cost is known.
    coverage = {}
    for identifier, (links, _origins) in eligible.items():
        for link in links:
            coverage.setdefault(link, set()).add(identifier)
    remaining = set(eligible)
    chosen = []
    while remaining:
        link = min(
            (link for link, paths in coverage.items() if paths & remaining),
            key=lambda link: (-len(coverage[link] & remaining), link.model_dump_json()),
        )
        chosen.append(link)
        remaining -= coverage[link]
    rows = []
    for identifier, (links, origins) in sorted(eligible.items()):
        selected = next(link for link in chosen if link in links)
        tokens = frozenset(_citation_footer(origins[selected]).split())
        rows.append(
            _FactRow(
                _safe_text(
                    f"{identifier} | {t('per_path')} | {selected.source} -> {selected.target} "
                    f"| {selected.type}/{selected.mechanism} | {selected.region} "
                    f"| {t('breaks', count=len(coverage[selected]))}",
                    emitted=tokens,
                ),
                footer="".join(f"\n{token}" for token in sorted(tokens)),
                emitted=tokens,
            )
        )
    for link in chosen:
        # Only count paths not already covered by an earlier fix for the ordering.
        identifiers = sorted(coverage[link])
        origins = next(origins[link] for links, origins in eligible.values() if link in links)
        tokens = frozenset(_citation_footer(origins).split())
        rows.append(
            _FactRow(
                _safe_text(
                    f"{t('priority')} | {link.source} -> {link.target} | "
                    f"{t('breaks', count=len(identifiers))} | {','.join(identifiers)}",
                    emitted=tokens,
                ),
                footer="".join(f"\n{token}" for token in sorted(tokens)),
                emitted=tokens,
            )
        )
    summary = [
        _FactRow(
            t(
                "summary",
                confirmed=len(eligible),
                excluded=excluded,
                truncated=sum(search.truncated for search, _ in searches),
            )
        ),
        _FactRow(t("limits")),
        _FactRow(t("filters")),
    ]
    heading = f"8.9 | {get_item_title('8.9', language)}"
    return _render_item_page(
        item,
        [summary, *_pack_item_facts(item, rows, heading=heading)],
        page,
        project.account_id,
        heading=heading,
        language=language,
    )


def _attack_inventory_pages(
    directory, item, project, page, *, region, resource_type, resources, identity
):
    """8.1/8.2: bounded projections of verified, saved evidence; never test a route."""
    language = resolve_project_language(project.language)

    def t(key, **values):
        return engine_text(f"attack.{key}", language, **values)

    def cited(body, origins):
        tokens = _citation_footer(origins).split()
        # Never pass an email or an address embedded in an inventory identifier onward.
        body = re.sub(
            r"(?<![\w@])[^\s|@]+@[^\s|@]+|(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)",
            lambda match: "redacted-" + sha256(match.group().encode()).hexdigest()[:12],
            body,
        )
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def selected(kind, where, identifier):
        return (
            region in (None, where)
            and resource_type in (None, kind)
            and (resources is None or identifier in resources)
            and (identity is None or identity == identifier)
        )

    rows = []
    considered = excluded = 0
    if item.id == "8.2":
        scope = {"account_id": project.account_id, "partition": project.partition}
        regions, sources = current_account_inventory_sources(
            directory,
            **scope,
            global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
            regional_keys=REGIONAL_DATA_STORES,
        )
        locations, _ = current_full_regional_sources(
            directory, DATA_STORE_LOCATIONS, **scope, global_key=True
        )
        inventory = data_store_inventory(regions, sources, next(iter(locations), None))
        logbook = read_logbook(directory)
        declarations = logbook.sensitivity_declarations()
        for store in inventory.stores:
            if not selected(store.kind, store.region, store.resource):
                continue
            declaration = declarations.get((store.kind, store.region, store.resource))
            accepted = declaration is not None and declaration.sensitive == "yes"
            considered += int(accepted)
            excluded += int(not accepted)
            origins = (
                Origin(source.snapshot, source.entry.key, source.region)
                for source in store.sources
                if source.snapshot and source.entry
            )
            rows.append(
                cited(
                    f"{t('considered') if accepted else t('excluded')} | {store.kind} | "
                    f"{store.region} | {store.resource} | "
                    f"{'logbook #' + str(declaration.note_seq) if accepted else t('undeclared')}",
                    origins,
                )
            )
        for coverage in (inventory.scope, *inventory.coverage):
            if coverage.status in ("collected", "collected_empty"):
                continue
            if region not in (None, coverage.source.region) or resource_type not in (
                None,
                coverage.kind,
            ):
                continue
            excluded += 1
            source = coverage.source
            rows.append(
                cited(
                    f"{t('excluded')} | {coverage.kind} | {source.region} | "
                    f"{t('missing')} ({coverage.status})",
                    (Origin(source.snapshot, source.entry.key, source.region),)
                    if source.snapshot and source.entry
                    else (),
                )
            )
        if logbook.problems:
            excluded += 1
            rows.append(_FactRow(f"{t('excluded')} | {t('missing')} (logbook)"))
        if resource_type in (None, "security_control") and identity is None:
            from drystone.facts.security_services import summarize_security_services

            control_keys = {
                "guardduty": "guardduty/detectors",
                "securityhub": "securityhub/hub",
                "config": "config/recorders",
                "inspector": "inspector2/account_status",
                "macie": "macie2/session",
                "cloudtrail": "cloudtrail/management_event_coverage",
                "access_analyzer": "accessanalyzer/analyzers",
            }
            snapshot = current_snapshot(directory)
            if snapshot is None:
                excluded += 1
                rows.append(_FactRow(f"{t('excluded')} | security_control | {t('missing')}"))
            else:
                view, _ = _verified_fact_view(directory, snapshot, control_keys.values())
                entries = [
                    entry for (key, _), (entry, _) in view.items() if key in control_keys.values()
                ]
                controls = summarize_security_services(entries)
                for where in project.regions:
                    if region not in (None, where):
                        continue
                    for name, key in control_keys.items():
                        if resources is not None and name not in resources:
                            continue
                        finding = controls.get(where, {}).get(name, {})
                        state = (
                            finding.get("status")
                            if name not in ("cloudtrail", "access_analyzer")
                            else finding.get("covered" if name == "cloudtrail" else "exists")
                        )
                        accepted = state in ("enabled", True)
                        considered += int(accepted)
                        excluded += int(not accepted)
                        source = view.get((key, where))
                        state_label = (
                            t("enabled")
                            if accepted
                            else t("missing")
                            if state in (None, "unknown")
                            else t("disabled")
                        )
                        rows.append(
                            cited(
                                f"{t('considered') if accepted else t('excluded')} | "
                                f"security_control | {where} | {name} | {state_label}",
                                (Origin(source[1], key, where),) if source else (),
                            )
                        )
    else:
        # 8.1 begins with saved 2.1 public-entry observations. Observations without a
        # supported public signal are exclusions rather than inferred reachability.
        from drystone.facts.exposure import exposure_fact

        snapshot = current_snapshot(directory)
        if snapshot is None:
            excluded += 1
            rows.append(_FactRow(f"{t('excluded')} | public_entry | {t('missing')}"))
        else:
            keys = EXPOSURE_SOURCES[EXPOSURE_ITEMS["2.1"]]
            view, _ = _verified_fact_view(directory, snapshot, keys)
            fact = exposure_fact(EXPOSURE_ITEMS["2.1"], view, regions=project.regions)
            for observation in fact["rows"]:
                values = observation["values"]
                where = observation["region"]
                identifier = next(
                    (
                        values[k]
                        for k in ("resource", "instance", "interface", "load_balancer", "api")
                        if isinstance(values.get(k), str)
                    ),
                    None,
                )
                if identifier is None:
                    continue
                accepted = values.get("exposure") == "effective"
                origins = tuple(
                    Origin(view[ref][1], ref[0], ref[1])
                    for ref in observation.get("evidence_keys", ())
                    if ref in view
                )
                kinds = ["public_entry"]
                if accepted and values.get("resource_kind") == "compute":
                    kinds.append("exposed_component")
                for kind in kinds:
                    if not selected(kind, where, identifier):
                        continue
                    considered += int(accepted)
                    excluded += int(not accepted)
                    rows.append(
                        cited(
                            f"{t('considered') if accepted else t('excluded')} | {kind} | "
                            f"{where} | {identifier}" + ("" if accepted else f" | {t('missing')}"),
                            origins,
                        )
                    )
            for gap in fact["coverage"]:
                if gap.get("unknown") and region in (None, gap["region"]):
                    excluded += 1
                    rows.append(_FactRow(f"{t('excluded')} | {gap['region']} | {t('missing')}"))
    if item.id == "8.1" and resource_type in (None, "assumed_compromise"):
        scope = {"account_id": project.account_id, "partition": project.partition}
        lambda_inventory = current_linked_inventory(directory, LAMBDA_KEY, **scope)
        ec2_inventory = current_linked_inventory(directory, EC2_KEY, **scope)
        ecs_tasks, _ = current_full_regional_sources(directory, ECS_TASKS_KEY, **scope)
        ecs_definitions, _ = current_full_regional_sources(directory, ECS_DEFINITIONS_KEY, **scope)
        authorization = current_full_collected_global_sources(directory, AUTHORIZATION_KEY, **scope)
        roles = run_fact(
            WORKLOAD_ROLES_FACT,
            get_phase("phase-5"),
            {},
            **scope,
            linked_inventory=lambda_inventory,
            linked_ec2_inventory=ec2_inventory,
            workload_authorization=authorization,
            ecs_task_sources=ecs_tasks,
            ecs_definition_sources=ecs_definitions,
        )
        network_snapshot = current_snapshot(directory)
        network_view = (
            _verified_fact_view(directory, network_snapshot, ("ec2/network_interfaces",))[0]
            if network_snapshot is not None
            else {}
        )
        for observation in (*roles["records"], *roles["ecs_records"]):
            identifier = (
                observation.get("function_arn")
                or observation.get("instance_id")
                or observation.get("task_arn")
            )
            where = observation.get("region")
            if not isinstance(identifier, str) or not selected(
                "assumed_compromise", where, identifier
            ):
                continue
            accepted = observation.get("assignment") == "observed" or (
                observation.get("role_type") == "task_role"
                and observation.get("status") == "configured"
            )
            if not accepted:
                source = network_view.get(("ec2/network_interfaces", where))
                interfaces = records(source[0].data) if source else None
                if (
                    observation.get("instance_id")
                    and interfaces
                    and any(
                        isinstance(interface.get("Attachment"), Mapping)
                        and interface["Attachment"].get("InstanceId") == observation["instance_id"]
                        for interface in interfaces
                    )
                ):
                    excluded += 1
                    rows.append(
                        cited(
                            f"{t('excluded')} | {t('assumed_compromise')} | {where} | "
                            f"{identifier} | {t('network_only_limit')}",
                            (Origin(source[1], "ec2/network_interfaces", where),),
                        )
                    )
                continue
            role_arn = (
                observation.get("role_arn")
                or observation.get("override_role_arn")
                or observation.get("definition_role_arn")
            )
            if not isinstance(role_arn, str) or not role_arn.startswith(
                f"arn:{project.partition}:iam::{project.account_id}:role/"
            ):
                continue
            source = observation.get("snapshot")
            key = observation.get("key")
            if not source or not key:
                continue
            considered += 1
            rows.append(
                cited(
                    f"{t('considered')} | {t('assumed_compromise')} | {where} | {identifier}",
                    (Origin(source, key, where),),
                )
            )
    if item.id == "8.1" and resource_type in (None, "external_account"):
        review = _shared_account_sources(directory, project)
        seen = set()
        for route_row in review.rows:
            if not re.fullmatch(r"[0-9]{12}", route_row.account):
                continue
            if not selected("external_account", route_row.region, route_row.account):
                continue
            key = (route_row.account, route_row.region)
            if key in seen:
                continue
            seen.add(key)
            considered += 1
            origins = (
                Origin(source.snapshot, source.key, source.region)
                for source in route_row.sources
                if source.snapshot
            )
            rows.append(
                cited(
                    f"{t('considered')} | external_account | {route_row.region} | "
                    f"{route_row.account}",
                    origins,
                )
            )
        for coverage in review.coverage:
            if coverage.status in ("collected", "collected_empty"):
                continue
            if region not in (None, coverage.source.region):
                continue
            excluded += 1
            source = coverage.source
            rows.append(
                cited(
                    f"{t('excluded')} | external_account | {source.region} | "
                    f"{t('missing')} ({coverage.status})",
                    (Origin(source.snapshot, source.key, source.region),)
                    if source.snapshot
                    else (),
                )
            )
    if item.id == "8.1" and resource_type in (None, "external_account"):
        from drystone.facts.iam.evaluate import ConditionMode, DecisionStatus, evaluate

        snapshot = current_snapshot(directory)
        if snapshot is not None:
            view, _ = _verified_fact_view(directory, snapshot, ("iam/authorization_details",))
            auth = view.get(("iam/authorization_details", "global"))
            if auth and isinstance(auth[0].data, Mapping):
                for role in auth[0].data.get("RoleDetailList", ()):
                    if not isinstance(role, Mapping):
                        continue
                    trust, arn = role.get("AssumeRolePolicyDocument"), role.get("Arn")
                    if not isinstance(arn, str) or not isinstance(trust, Mapping):
                        continue
                    for account in sorted(
                        _attack_trust_accounts(trust, project.partition, project.account_id)
                    ):
                        if not selected("external_account", "global", account):
                            continue
                        principal = f"arn:{project.partition}:iam::{account}:root"
                        decision = evaluate(
                            [trust],
                            "sts:AssumeRole",
                            arn,
                            principal=principal,
                            condition_mode=ConditionMode.POSTURE,
                            implicit_resource=True,
                        ).status
                        if decision is not DecisionStatus.ALLOW:
                            excluded += 1
                            continue
                        considered += 1
                        rows.append(
                            cited(
                                f"{t('considered')} | external_account | global | {account}",
                                (Origin(auth[1], "iam/authorization_details", "global"),),
                            )
                        )
    if item.id == "8.1" and resource_type in (None, "identity"):
        snapshot = current_snapshot(directory)
        if snapshot is not None:
            view, unverified = _verified_fact_view(
                directory, snapshot, BROAD_PERMISSIONS_EVIDENCE_KEYS
            )
            fact = run_fact(
                BROAD_PERMISSIONS_FACT,
                get_phase("phase-5"),
                view,
                account_id=project.account_id,
                unverified_sources=unverified,
            )
            entries = {key: entry for (key, where), (entry, _) in view.items() if where == "global"}
            summary = PermissionSummary("5.3", fact, entries)
            for name, arn in sorted(summary.identities.items()):
                identifier = arn or name
                if not selected("identity", "global", identifier):
                    continue
                count = summary.totals(summary.by_identity[name])
                if not count.signals and not count.gaps:
                    continue
                accepted = count.signals > 0
                considered += int(accepted)
                excluded += int(not accepted)
                problem, matching = summary.filtered(identity=name, policy=None, family=None)
                keys = (
                    {key for _, sources in matching for key in sources}
                    if problem is None
                    else set()
                )
                origins = (
                    Origin(view[(key, "global")][1], key, "global")
                    for key in sorted(keys)
                    if (key, "global") in view
                )
                rows.append(
                    cited(
                        f"{t('considered') if accepted else t('excluded')} | identity | global | "
                        f"{identifier} | {t('broad_state') if accepted else t('missing')}",
                        origins,
                    )
                )
    if item.id == "8.1" and resource_type in (None, "identity"):
        snapshot = current_snapshot(directory)
        if snapshot is not None:
            view, unverified = _verified_fact_view(
                directory, snapshot, PERMISSIONS_LIMITS_EVIDENCE_KEYS
            )
            fact = run_fact(
                PRIVILEGE_CHANGE_FACT,
                get_phase("phase-5"),
                view,
                account_id=project.account_id,
                unverified_sources=unverified,
            )
            for assignment in fact["assignments"]:
                if not assignment["signals"]:
                    continue
                identifier = assignment.get("identity_arn")
                if not isinstance(identifier, str) or not selected(
                    "identity", "global", identifier
                ):
                    continue
                considered += 1
                keys = {
                    assignment.get("assignment_evidence"),
                    assignment.get("document", {}).get("evidence_key"),
                }
                origins = (
                    Origin(view[(key, "global")][1], key, "global")
                    for key in sorted(keys - {None})
                    if (key, "global") in view
                )
                rows.append(
                    cited(
                        f"{t('considered')} | identity | global | {identifier} | "
                        f"{t('privilege_state')}",
                        origins,
                    )
                )
            for _gap in fact["assignment_gaps"] if region in (None, "global") else ():
                excluded += 1
                rows.append(_FactRow(f"{t('excluded')} | identity | {t('missing')}"))
    # The phase-5 evaluator supplies administrative signals, not a full-access verdict.
    # Its assignment rows also make an identity a plausible starting position.
    if identity is None or resource_type in (None, "identity", "administration"):
        snapshot = current_snapshot(directory)
        if snapshot is None:
            excluded += 1
            rows.append(_FactRow(f"{t('excluded')} | identity | {t('missing')}"))
        else:
            view, unverified = _verified_fact_view(
                directory, snapshot, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
            )
            fact = run_fact(
                ADMINISTRATIVE_PERMISSIONS_FACT,
                get_phase("phase-5"),
                view,
                account_id=project.account_id,
                partition=project.partition,
                unverified_sources=unverified,
            )
            for principal in fact["identities"]:
                identifier = principal.get("identity_arn")
                if not isinstance(identifier, str) or not selected(
                    "administration" if item.id == "8.2" else "identity", "global", identifier
                ):
                    continue
                accepted = bool(principal["administrative_grants"])
                considered += int(accepted)
                excluded += int(not accepted)
                keys = {"iam/authorization_details"}
                keys.update(
                    grant["document"]["evidence_key"]
                    for grant in principal["administrative_grants"]
                    if grant.get("document", {}).get("evidence_key")
                )
                origins = (
                    Origin(view[(key, "global")][1], key, "global")
                    for key in sorted(keys)
                    if (key, "global") in view
                )
                unresolved = (
                    fact["assignment_coverage"] != "complete"
                    or principal["evaluated_request"]["grant_observation"] == "unknown"
                )
                state_label = (
                    t("admin_state") if accepted else t("missing") if unresolved else t("no_signal")
                )
                rows.append(
                    cited(
                        f"{t('considered') if accepted else t('excluded')} | "
                        f"{'administration' if item.id == '8.2' else 'identity'} | global | "
                        f"{identifier} | {state_label}",
                        origins,
                    )
                )
            for _gap in fact["coverage_gaps"] if region in (None, "global") else ():
                excluded += 1
                rows.append(_FactRow(f"{t('excluded')} | identity | {t('missing')}"))
    if (
        item.id == "8.2"
        and region in (None, "global")
        and resource_type in (None, "account_administration")
        and identity is None
        and (resources is None or "account:administration" in resources)
    ):
        _signals, fact, view = _attack_admin_signals(directory, project)
        keys = (
            sorted(
                {
                    key
                    for assignment in fact["assignments"]
                    if assignment["signals"]
                    for key in (
                        assignment.get("assignment_evidence"),
                        assignment.get("document", {}).get("evidence_key"),
                    )
                    if (key, "global") in view
                }
            )
            if fact is not None
            else []
        )
        if keys:
            considered += 1
            origins = (
                Origin(view[(key, "global")][1], key, "global")
                for key in keys
                if (key, "global") in view
            )
            rows.append(
                cited(
                    f"{t('considered')} | account_administration | global | "
                    f"account:administration | {t('account_admin')} | {t('admin_state')}",
                    origins,
                )
            )
        elif fact is not None and fact["coverage"] != "complete":
            excluded += 1
            rows.append(_FactRow(f"{t('excluded')} | account_administration | {t('missing')}"))
    details = _pack_item_facts(
        item,
        rows or [_FactRow(t("no_rows"))],
        heading=f"{item.id} | {get_item_title(item.id, language)}",
    )
    summary = [
        _FactRow(t("summary", considered=considered, excluded=excluded, pages=1 + len(details))),
        _FactRow(t("plan_limits")),
        _FactRow(t("filters")),
    ]
    if item.id == "8.2":
        summary.append(_FactRow(t("admin_limit")))
    summary.extend(rows[:2])
    return _render_item_page(
        item,
        [summary, *details],
        page,
        project.account_id,
        heading=f"{item.id} | {get_item_title(item.id, language)}",
        language=language,
    )


def _data_store_inventory_pages(
    directory, item, project, page, *, region, resource_type, resources
):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"data.inventory.{key}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source and source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def status(value):
        return engine_text(f"compute.inventory.status.{value}", language)

    scope = {"account_id": project.account_id, "partition": project.partition}
    regions, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    inventory = data_store_inventory(regions, sources, next(iter(locations), None))
    selected = None if resources is None else frozenset(resources)
    visible = [
        row
        for row in inventory.stores
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (selected is None or row.resource in selected)
    ]

    def counts(values):
        return (
            ", ".join(f"{value}={count}" for value, count in sorted(Counter(values).items())) or "—"
        )

    logbook = read_logbook(directory)
    declarations = logbook.sensitivity_declarations()

    def declaration(row):
        return declarations.get((row.kind, row.region, row.resource))

    def sensitivity_status(value):
        return engine_text(f"data.sensitivity.{value}", language)

    def sensitivity_line(row):
        declared = declaration(row)
        status = sensitivity_status(declared.sensitive if declared else "none")
        ref = text("sensitivity_ref", seq=declared.note_seq) if declared else ""
        return engine_text("data.sensitivity.label", language, status=status) + ref

    sensitivity_counts = Counter(
        declared.sensitive if (declared := declaration(row)) else "none" for row in visible
    )

    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(text("summary", count=len(visible))),
        _FactRow(text("by_type", counts=counts(row.kind for row in visible))),
        _FactRow(text("by_region", counts=counts(row.region for row in visible))),
        _FactRow(
            text(
                "sensitivity_counts",
                counts="; ".join(
                    f"{sensitivity_status(value)}={sensitivity_counts[value]}"
                    for value in ("yes", "no", "unresolved", "none")
                ),
            )
        ),
        *(_FactRow(text(key)) for key in ("filters", "outside", "pointers", "tags", "declare")),
        _FactRow(text("sensitivity_limit")),
    ]
    if logbook.problems:
        summary.append(_FactRow(text("sensitivity_incomplete")))
    summary.append(_phase7_scope_row(directory, project, language))
    regional_scope = inventory.scope
    scope_row = cited(
        text("scope_detail", status=status(regional_scope.status)), regional_scope.source
    )
    if regional_scope.status != "collected":
        summary.append(scope_row)
    if inventory.unknown_bucket_regions:
        summary.append(
            cited(
                text("bucket_region", count=inventory.unknown_bucket_regions), inventory.locations
            )
        )
    if inventory.unlisted_buckets:
        summary.append(
            cited(text("bucket_mismatch", count=inventory.unlisted_buckets), inventory.locations)
        )

    gaps = defaultdict(Counter)
    detail = [scope_row]
    for row in inventory.coverage:
        detail.append(
            cited(
                text(
                    "coverage", kind=row.kind, region=row.source.region, status=status(row.status)
                ),
                row.source,
            )
        )
        if row.status not in ("collected", "collected_empty"):
            gaps[row.kind][row.status] += 1
    for kind, statuses in gaps.items():
        states = ", ".join(f"{status(state)}={count}" for state, count in sorted(statuses.items()))
        summary.append(_FactRow(text("gaps", kind=kind, counts=states)))

    if inventory.not_applicable and all(
        value is None for value in (region, resource_type, resources)
    ):
        summary.append(
            cited(
                text("not_applicable"),
                regional_scope.source,
                sources.get((DATA_STORE_BUCKETS, "global")),
            )
        )

    store_rows = [
        cited(
            text("row", kind=row.kind, region=row.region, resource=row.resource)
            + " | "
            + sensitivity_line(row)
            + (
                " | " + text("name_hint", hints=", ".join(row.name_hints)) if row.name_hints else ""
            ),
            *row.sources,
        )
        for row in visible
    ]
    details = _pack_item_facts(item, chain(store_rows, detail), heading=heading)
    summary.append(_FactRow(text("details", total=1 + len(details))))
    for row in store_rows[:2]:
        if sum(len(line.body) + 1 for line in (*summary, row)) > _EVIDENCE_PAGE_PAYLOAD:
            break
        summary.append(row)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _shared_account_sources(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    full = {}
    for key in (*sharing.GLOBAL_KEYS, *sharing.REGIONAL_KEYS, kms_policy.ORG):
        captures, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key in (*sharing.GLOBAL_KEYS, kms_policy.ORG)
        )
        full.update(((key, source.region), source) for source in captures)
    regions = {region for key, region in full if key in sharing.REGIONAL_KEYS}
    return sharing.shared_accounts(
        full, _key_policy_sources(directory, project), full_regions=regions, **scope
    )


def _shared_account_pages(
    directory,
    item,
    project,
    page,
    *,
    region=None,
    resource_type=None,
    resources=None,
    identity=None,
):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.sharing.{label}", language, **values)

    def status(value):
        prefix = (
            "data.key_policies"
            if value in ("parse_error", "not_found")
            else "compute.inventory.status"
        )
        return engine_text(f"{prefix}.{value}", language)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.key, source.region)
            for source in sources
            if source.snapshot
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    review = _shared_account_sources(directory, project)
    trust_note = _FactRow(text("iam_trust_unavailable"))
    trust_view = current_snapshot(directory)
    if trust_view is not None:
        verified, unverified = _verified_fact_view(
            directory, trust_view, CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS
        )
        scoped = _verified_trust_scope(directory, verified, project)
        trust_entries = {
            key: entry for (key, region), (entry, _) in verified.items() if region == "global"
        }
        if AUTHORIZATION_KEY in scoped:
            from drystone.facts.iam.cross_account_trust import _organization_context
            from drystone.facts.iam.external_access import external_access

            context, _, _ = _organization_context(
                trust_entries, project.account_id, project.partition, scoped, unverified
            )
            fact = external_access(
                trust_entries,
                management_account_id=context.get("management_account_id"),
                management_evidence_keys=tuple(context.get("management_evidence_keys", ())),
            )
            counts = fact["account_counts"]
            origins = [
                Origin(verified[key, "global"][1], key, "global")
                for key in fact["evidence_keys"]
                if (key, "global") in verified
            ]
            tokens = _citation_footer(origins).split()
            trust_note = _FactRow(
                " | ".join(
                    [
                        text(
                            "iam_trust_counts",
                            total=counts["cross_account_total_including_management"],
                            management=counts["within_organization"],
                        ),
                        *tokens,
                    ]
                ),
                emitted=frozenset(tokens),
            )
    visible = [
        row
        for row in review.rows
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (identity is None or identity and identity in (row.account, row.principal))
        and (resources is None or any(value and value in resources for value in row.selectors))
    ]
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    kinds = Counter(row.kind for row in visible)
    summary = [
        _FactRow(
            text(
                "summary",
                routes=len(visible),
                resources=len({(r.kind, r.region, r.resource) for r in visible}),
                accounts=len({r.account for r in visible}),
            )
        ),
        trust_note,
        *(
            _FactRow(text(label))
            for label in ("filters", "public", "limits", "out_of_scope", "findings")
        ),
    ]
    if kinds:
        # Put the count first so the literal filter code does not look like a secret field.
        summary.append(
            _FactRow(
                text(
                    "kinds",
                    counts=", ".join(f"{count} × {kind}" for kind, count in sorted(kinds.items())),
                )
            )
        )
    else:
        summary.append(_FactRow(text("zero_routes")))
    summary.append(_phase7_scope_row(directory, project, language))
    if review.destination_unknown:
        summary.append(_FactRow(text("destination_unknown", count=review.destination_unknown)))
    gaps = [entry for entry in review.coverage if entry.gap]
    if gaps:
        states = Counter(entry.status for entry in gaps)
        affected = Counter(entry.source.key for entry in gaps)
        summary.extend(
            (
                _FactRow(
                    text(
                        "gaps",
                        counts=", ".join(
                            f"{status(state)}={count}" for state, count in sorted(states.items())
                        ),
                    )
                ),
                _FactRow(
                    text(
                        "affected",
                        keys=", ".join(f"{key}={count}" for key, count in sorted(affected.items())),
                    )
                ),
            )
        )
    if review.not_applicable and all(
        value is None for value in (region, resource_type, resources, identity)
    ):
        scope = next(
            entry.source for entry in review.coverage if entry.source.key == DATA_STORE_REGIONS
        )
        summary.append(cited(text("not_applicable"), scope))

    detail_rows = []
    for row in visible:
        body = text(
            "row",
            region=row.region,
            kind=row.kind,
            resource=row.display_resource,
            account=row.account,
            route=text(row.route),
            relationship=text("known" if row.known_relationship else "confirm"),
        )
        if row.proposal_withheld_deny:
            body += " | " + text("deny_withheld")
        if row.principal and row.principal != row.account:
            body += " | " + text("principal", value=row.principal)
        if row.related_resource:
            body += " | " + text(
                "target" if row.route == "replication" else "bucket", value=row.related_resource
            )
        detail_rows.append(cited(body, *row.sources))
    provenance = (
        cited(
            text(
                "coverage",
                key=entry.source.key,
                region=entry.source.region,
                status=status(entry.status),
            ),
            entry.source,
        )
        for entry in review.coverage
        if entry.source.snapshot
    )
    details = _pack_item_facts(item, chain(detail_rows, provenance), heading=heading)
    summary.append(_FactRow(text("details", total=1 + len(details))))
    for row in detail_rows[:2]:
        if (
            len(heading) + sum(len(line.body) + 1 for line in (*summary, row))
            > _EVIDENCE_PAGE_PAYLOAD
        ):
            break
        summary.append(row)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_shared_account_findings(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    rows = [row for row in _shared_account_sources(directory, project).rows if row.propose]
    if not rows:
        return
    category = "data_shared_with_external_account"
    citations = tuple(
        dict.fromkeys(
            SnapshotCitation(snapshot=source.snapshot, key=source.key, region=source.region)
            for row in rows
            for source in row.sources
            if source.snapshot
        )
    )
    subjects = sorted({f"{row.display_resource} ({row.region}, {row.account})" for row in rows})
    language = resolve_project_language(project.language)

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-7"
            and entry.category == category
            for entry in view.entries
        ):
            raise SkipProposal

    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": category,
                "phase_id": "phase-7",
                "item_id": "7.11",
                "severity": "medium",
                "title": engine_text("data.sharing.finding_title", language),
                "description": engine_text(
                    "data.sharing.finding_description", language, resources=", ".join(subjects)
                ),
                "citations": citations,
            },
            guard=guard,
        )


def _key_policy_sources(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    full = {}
    for key in kms_policy.ACTIONS:
        rows, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key in (kms_policy.AUTH, kms_policy.ORG)
        )
        full.update(((key, source.region), source) for source in rows)
    regions = tuple(region for key, region in full if key == kms_policy.KEYS)
    capture = inventory.get(
        (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
    )
    return kms_policy.key_policies(regions, full, capture, **scope)


def _key_policy_pages(
    directory, item, project, page, *, region, resource_type, resources, identity
):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.key_policies.{label}", language, **values)

    def status(value):
        if value in ("parse_error", "not_found"):
            return text(value)
        return engine_text(f"compute.inventory.status.{value}", language)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.key, source.region)
            for source in sources
            if source.snapshot
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    review = _key_policy_sources(directory, project)
    keys = {
        k.arn: k
        for k in review.keys
        if region in (None, k.region)
        and (resources is None or k.arn in resources or k.id in resources)
    }
    declarations = [
        row
        for row in review.declarations
        if row.arn in keys
        and resource_type in (None, row.kind)
        and (
            identity is None
            or (identity and identity in (row.principal, row.retiring, row.issuing, row.account))
        )
    ]
    if identity is not None or resource_type is not None:
        matching = {row.arn for row in declarations}
        keys = {arn: k for arn, k in keys.items() if arn in matching}
    duty_sources = defaultdict(lambda: defaultdict(set))
    for row in declarations:
        if row.principal == "*":
            continue
        for duty in ("admin", "use"):
            if duty in row.flags:
                duty_sources[row.arn, row.principal][duty].add(row.source)
    overlaps = {
        pair: set.union(*duties.values())
        for pair, duties in duty_sources.items()
        if len(duties) == 2
    }
    overlap_keys = {arn for arn, _ in overlaps}
    summary = [
        _FactRow(
            text(
                "summary",
                keys=len(keys),
                policies=sum(row.kind == "policy" for row in declarations),
                grants=sum(row.kind == "grant" for row in declarations),
                overlaps=len(overlaps),
                stale=sum("possibly_stale" in row.flags for row in declarations),
            )
        ),
        *(_FactRow(text(label)) for label in ("filters", "declarations", "legacy", "findings")),
        _phase7_scope_row(directory, project, language),
    ]
    gaps = defaultdict(Counter)
    for coverage in review.coverage:
        if coverage.gap:
            gaps[coverage.source.key][coverage.status] += 1
    for key, states in sorted(gaps.items()):
        counts = ", ".join(f"{status(state)}={count}" for state, count in sorted(states.items()))
        summary.append(_FactRow(text("gaps", key=key, counts=counts)))
    read_gaps = Counter(
        (read.source.key, read.status)
        for k in review.keys
        for read in (k.inventory, k.policies, k.grants)
        if read.gap
    )
    if read_gaps:
        counts = ", ".join(
            f"{key}: {status(state)}={count}" for (key, state), count in sorted(read_gaps.items())
        )
        summary.append(_FactRow(text("key_gaps", counts=counts)))
    if review.not_applicable and all(
        value is None for value in (region, resource_type, resources, identity)
    ):
        summary.append(cited(text("not_applicable"), review.scope.source))

    def key_row(k):
        return cited(
            text(
                "key",
                region=k.region,
                key=k.arn,
                state=k.state or text("unknown"),
                policies=status(k.policies.status),
                grants=status(k.grants.status),
                imported=text("imported") if k.imported else "",
                separation=text("overlap" if k.arn in overlap_keys else "no_overlap"),
            ),
            k.inventory.source,
            k.policies.source,
            k.grants.source,
        )

    def declaration_row(row):
        details = []
        if row.kind == "grant":
            details.extend(
                text(label, value=value)
                for label, value in (
                    ("retiring", row.retiring),
                    ("issuing", row.issuing),
                    ("date", row.date),
                    ("constraints", ", ".join(row.constraints)),
                )
                if value
            )
        details.extend(text(flag) for flag in row.flags)
        body = text(
            row.kind,
            region=row.source.region,
            key=row.arn,
            principal=row.principal,
            actions=", ".join(row.actions),
            grant=row.grant,
            policy=row.policy,
            statement=row.statement,
            effect=row.effect,
            principal_selector=row.principal_selector,
            action_selector=row.action_selector,
        )
        return cited(" | ".join((body, *details)), *row.sources)

    key_rows = [key_row(k) for k in keys.values()]
    declaration_rows = [declaration_row(row) for row in declarations]
    duties = (
        cited(
            text("overlap_row", key=arn, principal=principal),
            *sorted(sources, key=lambda source: (source.key, source.region, source.snapshot or "")),
        )
        for (arn, principal), sources in overlaps.items()
    )
    coverage_rows = (
        cited(
            text(
                "coverage", key=row.source.key, region=row.source.region, status=status(row.status)
            ),
            row.source,
        )
        for row in review.coverage
        if row.source.snapshot and region in (None, row.source.region)
    )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(
        item, chain(key_rows, declaration_rows, duties, coverage_rows), heading=heading
    )
    summary.append(_FactRow(text("details", total=1 + len(details))))
    for preview in (*key_rows[:1], *declaration_rows[:1]):
        if (
            len(heading) + sum(len(row.body) + 1 for row in (*summary, preview))
            <= _EVIDENCE_PAGE_PAYLOAD
        ):
            summary.append(preview)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_key_policy_findings(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    review = _key_policy_sources(directory, project)
    inventory = {key.arn: key.inventory.source for key in review.keys}
    language = resolve_project_language(project.language)
    for label, category, severity in (
        ("open", "kms_policy_open_to_any_principal", "critical"),
        ("external", "kms_key_shared_with_external_account", "medium"),
    ):
        rows = [
            row
            for row in review.declarations
            if ("open" in row.flags if label == "open" else row.external_account is not None)
        ]
        if not rows:
            continue
        citations = tuple(
            dict.fromkeys(
                SnapshotCitation(snapshot=source.snapshot, key=source.key, region=source.region)
                for row in rows
                for source in (inventory[row.arn], row.source)
                if source.snapshot
            )
        )
        subjects = sorted(
            {row.arn if label == "open" else f"{row.arn} ({row.external_account})" for row in rows}
        )

        def guard(view, category=category):
            if captures(view) != expected or any(
                isinstance(entry, ProposedFinding)
                and entry.phase_id == "phase-7"
                and entry.category == category
                for entry in view.entries
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": category,
                    "phase_id": "phase-7",
                    "item_id": "7.4",
                    "severity": severity,
                    "title": engine_text(f"data.key_policies.{label}_title", language),
                    "description": engine_text(
                        f"data.key_policies.{label}_description", language, keys=", ".join(subjects)
                    ),
                    "citations": citations,
                },
                guard=guard,
            )


_IAM_IDENTITY_ARN = re.compile(r"arn:[a-z0-9-]+:iam::[0-9]{12}:(user|role)/(?:[^/\s]+/)*([^/\s]+)")


def _grouped_identity_form(identity: str) -> str:
    """Key an identity as kind/name in every item: 5.9 and 5.10 already do, 7.5 returns ARNs."""
    if match := _IAM_IDENTITY_ARN.fullmatch(identity):
        return f"{match[1]}/{match[2]}"
    return identity


def _store_access_routes_pages(
    directory,
    item,
    project,
    page,
    *,
    region,
    resource_type,
    resources,
    identity,
    route,
    grouped=False,
):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.routes.{label}", language, **values)

    if page < 1:
        return _wrapped(_FACT_SOURCE, text("page_start"))
    if route is not None and route not in data_routes.ROUTES:
        return _wrapped(_FACT_SOURCE, text("filters"))
    scope = {"account_id": project.account_id, "partition": project.partition}
    captured, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    inventory = data_store_inventory(captured, sources, next(iter(locations), None))
    logbook = read_logbook(directory)
    declarations = logbook.sensitivity_declarations()
    sensitive = {
        key: declaration for key, declaration in declarations.items() if declaration.is_sensitive
    }
    # The inventory identity includes the store type and location, including literal unknown.
    scoped_stores = tuple(
        row for row in inventory.stores if not sensitive or data_routes.store_key(row) in sensitive
    )
    stores = [
        row
        for row in scoped_stores
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (resources is None or row.resource in resources)
    ]
    changes, iam, workload_reason = _workload_code_change_review(directory, project)
    settings = {}
    for key, global_key in [
        *((key, kind == "s3_bucket") for kind, (key, _) in SETTINGS.items()),
        (kms_inventory.ALIASES, False),
    ]:
        reads, _ = current_full_regional_sources(directory, key, global_key=global_key, **scope)
        settings.update({(key, row.region): row for row in reads})
    evidence = _data_access_sources(directory, project)
    review = data_routes.store_access_routes(
        stores, iam, evidence["data_access_sources"], settings, changes, **scope
    )
    if grouped:
        grouped_rows = defaultdict(set)
        for store in stores:
            for signal in review.routes[data_routes.store_key(store)]:
                name = review.identities.get(signal.identity, signal.identity)
                if data_routes.iam_identity(name):
                    grouped_rows[name].update(data_routes.capture_origins(*store.sources))
                    grouped_rows[name].update(signal.origins)
        limits = [f"7.5: {len(review.gaps)} route gaps"]
        limits.extend(
            f"7.5: {row.kind} {row.status}"
            for row in (inventory.scope, *inventory.coverage)
            if row.status not in ("collected", "collected_empty")
        )
        if workload_reason:
            limits.append(f"7.5: {workload_reason}")
        return grouped_rows, limits
    heading = f"{item.id} | {get_item_title(item.id, language)}"

    def cited(body, *origins):
        tokens = _citation_footer(origins).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def status(value):
        if value in {
            "unavailable",
            "external_key",
            "outside confirmed regions",
            "missing",
            "denied",
            "not readable from the audited account",
            "unreadable",
            "absent",
            "not_found",
            "parse_error",
            "pending_deletion",
            "unsupported",
            "region_disabled",
        }:
            return text(f"status.{value}")
        return engine_text(f"compute.inventory.status.{value}", language)

    route_rows, detail = [], []
    counts, matched_identities = Counter(), set()
    for store in stores:
        store_origins = data_routes.capture_origins(*store.sources)
        key = data_routes.store_key(store)
        signals = [
            s
            for s in review.routes[key]
            if route in (None, s.route)
            and data_routes.identity_matches(identity, s.identity, review.identities)
        ]
        store_line = text(
            "store",
            kind=store.kind,
            region=store.region,
            resource=store.resource,
            count=len(signals),
        )
        if declaration := sensitive.get(key):
            store_line += engine_text(
                "data.inventory.sensitivity_ref", language, seq=declaration.note_seq
            )
        detail.append(cited(store_line, *store_origins))
        for signal in sorted(
            signals,
            key=lambda s: (data_routes.ROUTES.index(s.route), s.identity, s.action, s.target),
        ):
            counts[signal.route] += 1
            name = review.identities.get(signal.identity, signal.identity)
            if data_routes.iam_identity(name):
                matched_identities.add(name)
            body = text(
                "row",
                kind=store.kind,
                region=store.region,
                resource=store.resource,
                route=signal.route,
                identity=signal.identity,
                action=signal.action,
                target=signal.target,
                declaration=text(signal.declaration),
            )
            if signal.reference:
                body += " | " + signal.reference
            if signal.statement is not None:
                body += " | " + text("statement", number=signal.statement)
            if signal.guarded:
                body += " | " + text("guarded")
            if signal.selector_scope and signal.selector_scope != "resource":
                body += " | " + text(f"selector.{signal.selector_scope}")
            if signal.kms_account_delegation:
                body += " | " + text("account_delegation")
            if signal.workload:
                body += " | " + text(
                    "via", workload=signal.workload, role=signal.role, action=signal.via
                )
            rendered = cited(body, *store_origins, *signal.origins)
            route_rows.append(rendered)
            detail.append(rendered)

    gaps = list(review.gaps)
    inventory_gap_count = 0
    for row in (inventory.scope, *inventory.coverage):
        if row.status not in ("collected", "collected_empty"):
            inventory_gap_count += 1
            gaps.append(
                data_routes.Gap(
                    row.kind, row.source.region, row.status, data_routes.capture_origins(row.source)
                )
            )
    workload_statuses = Counter()
    for kind, selected_region, state, observations in changes.coverage:
        if state in changes.limits:
            localized = engine_text(f"compute.change.limit.{state}", language)
        else:
            localized = status(state)
            workload_statuses[localized] += 1
        detail.append(
            cited(
                text("coverage", key=f"6.4/{kind}", region=selected_region, status=localized),
                *data_routes.change_origins(observations),
            )
        )
    for gap in gaps:
        detail.append(
            cited(
                text(
                    "coverage",
                    key=text("admin") if gap.key == "admin" else gap.key,
                    region=gap.region,
                    status=status(gap.status),
                ),
                *gap.origins,
            )
        )

    summary = [
        _FactRow(
            text(
                "summary",
                stores=len(stores),
                signals=sum(counts.values()),
                identities=len(matched_identities),
            )
        ),
        _FactRow(text("counts", **{label: counts[label] for label in data_routes.ROUTES})),
        _phase7_scope_row(directory, project, language),
        _FactRow(
            text(
                "sensitive_scope",
                count=len(scoped_stores),
                unmatched=len(sensitive) - len(scoped_stores),
            )
            if sensitive
            else text("scope")
        ),
        *(
            _FactRow(text(key))
            for key in (
                "filters",
                "signal_limit",
                "selector_limit",
                "store_limit",
                "key_limit",
                "workload_limit",
            )
        ),
        _FactRow(engine_text("data.inventory.outside", language)),
        _FactRow(
            text(
                "catalog",
                path=data_routes.ADMIN_CATALOG,
                actions=", ".join(
                    chain.from_iterable(data_routes.administration_actions().values())
                ),
            )
        ),
    ]
    if logbook.problems:
        summary.append(_FactRow(engine_text("data.inventory.sensitivity_incomplete", language)))
    if gaps:
        gap_statuses = Counter(status(gap.status) for gap in gaps)
        settings_keys = {key for key, _ in SETTINGS.values()} | {kms_inventory.ALIASES}
        iam_gaps = sum(gap.key in ("5.10", "admin") for gap in review.gaps)
        key_gaps = sum(gap.key in settings_keys for gap in review.gaps)
        summary.append(
            _FactRow(
                text(
                    "gap_groups",
                    inventory=inventory_gap_count,
                    iam=iam_gaps,
                    keys=key_gaps,
                    policies=len(review.gaps) - iam_gaps - key_gaps,
                )
            )
        )
        summary.append(
            _FactRow(
                text(
                    "gaps",
                    counts=", ".join(f"{state}={n}" for state, n in sorted(gap_statuses.items())),
                )
            )
        )
    if inventory.unknown_bucket_regions or inventory.unlisted_buckets:
        summary.append(
            cited(
                text(
                    "bucket_limit",
                    unknown=inventory.unknown_bucket_regions,
                    mismatch=inventory.unlisted_buckets,
                ),
                *data_routes.capture_origins(inventory.locations),
            )
        )
    if workload_reason:
        reason_keys = {
            "No current full snapshot.": "no_snapshot",
            "Current full snapshot scope could not be verified.": "unverified_snapshot",
            "No inventory is linked to the current full snapshot.": "no_link",
            "Linked inventory could not be verified.": "unverified_inventory",
        }
        summary.append(
            _FactRow(engine_text(f"compute.roles.{reason_keys[workload_reason]}", language))
        )
    if workload_statuses:
        summary.append(
            _FactRow(
                text(
                    "workload_coverage",
                    counts=", ".join(
                        f"{state}={n}" for state, n in sorted(workload_statuses.items())
                    ),
                )
            )
        )
    if changes.limits:
        limit_groups = data_routes.workload_limit_groups(changes.limits)
        summary.append(
            _FactRow(
                text(
                    "workload_gaps",
                    limits="; ".join(text(f"limit.{label}") for label in limit_groups),
                )
            )
        )
        for kind, count in sorted(changes.limits.items()):
            description = engine_text(f"compute.change.limit.{kind}", language)
            detail.append(
                cited(
                    text("workload_gap_detail", description=description, count=count),
                    *data_routes.change_origins(changes.iam_sources),
                )
            )
    if inventory.not_applicable and all(
        value is None for value in (region, resource_type, resources, identity, route)
    ):
        summary.append(
            cited(text("not_applicable"), *data_routes.capture_origins(inventory.scope.source))
        )
    details = _pack_item_facts(item, detail, heading=heading) if detail else []
    if details:
        summary.append(_FactRow(text("details", total=len(details) + 1)))
        previews = route_rows or detail
        for row in previews[:2]:
            if (
                len(heading) + sum(len(line.body) + 1 for line in (*summary, row))
                > _EVIDENCE_PAGE_PAYLOAD
            ):
                break
            summary.append(row)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _key_inventory_sources(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=KMS_ACTIVITY_INVENTORY
    )
    full = {}
    for key in (*kms_inventory.ACTIONS, *kms_inventory.SETTINGS):
        rows, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key == kms_inventory.BUCKETS
        )
        full.update(((key, source.region), source) for source in rows)
    regions = tuple(region for key, region in full if key == kms_inventory.KEYS)
    return kms_inventory.key_inventory(regions, full, inventory, **scope)


def _key_inventory_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.keys.{label}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def status(value):
        return engine_text(f"compute.inventory.status.{value}", language)

    inventory = _key_inventory_sources(directory, project)
    keys, aliases, dependencies = kms_inventory.select(
        inventory, region=region, resource_type=resource_type, resources=resources
    )
    scope = inventory.scope
    scope_row = _phase7_scope_row(directory, project, language)
    affected = sum(bool(dep.key and dep.key.at_risk) for dep in dependencies)
    external = sum(dep.external for dep in dependencies)
    unresolved = sum(not dep.external and dep.key is None for dep in inventory.dependencies)
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text("summary", keys=len(keys), aliases=len(aliases), dependencies=len(dependencies))
        ),
        _FactRow(
            text(
                "counts",
                disabled=sum(row.state == "Disabled" for row in keys),
                pending=sum(row.state in kms_inventory.PENDING for row in keys),
                empty=sum(row.usage.status == "empty" for row in keys),
                rotation=sum(row.rotation == "off" for row in keys),
                affected=affected,
                external=external,
            )
        ),
        *(
            _FactRow(text(label))
            for label in ("filters", "outside", "references_limit", "usage_limit", "rotation_limit")
        ),
    ]
    summary.append(scope_row)
    if unresolved:
        summary.append(_FactRow(text("unresolved_limit", count=unresolved)))
    usage_unknown = sum(row.status == "unknown" for row in inventory.usage)
    if usage_unknown:
        summary.append(_FactRow(text("usage_gap", count=usage_unknown)))

    gaps = defaultdict(Counter)
    for row in inventory.coverage:
        if row.gap:
            gaps[row.key][row.status] += 1
    for key, states in sorted(gaps.items()):
        counts = ", ".join(f"{status(state)}={count}" for state, count in sorted(states.items()))
        summary.append(_FactRow(text("gaps", key=key, counts=counts)))
    if inventory.not_applicable and all(
        value is None for value in (region, resource_type, resources)
    ):
        summary.append(cited(text("not_applicable"), scope.source))

    alias_sources = {
        row.source.region: row.source
        for row in inventory.coverage
        if row.key == kms_inventory.ALIASES
    }
    key_aliases = defaultdict(list)
    for alias in aliases:
        key_aliases[alias.target].append(alias.name)

    def alias_preview(arn):
        names = key_aliases[arn]
        if not names:
            return text("no_alias")
        return names[0] + (text("more_aliases", count=len(names) - 1) if len(names) > 1 else "")

    key_rows = [
        cited(
            text(
                "key",
                region=row.region,
                arn=row.arn,
                alias=alias_preview(row.arn),
                state=row.state or text("unknown"),
                manager=text(row.manager) if row.manager else text("unknown"),
                origin=row.origin or text("unknown"),
                rotation=text(row.rotation)
                + (text("period", days=row.period) if row.period else ""),
                usage=text(f"usage_{row.usage.status}"),
            ),
            row.source,
            alias_sources[row.region],
            row.rotation_source,
        )
        for row in keys
    ]
    alias_rows = [
        cited(
            text(
                "alias",
                region=row.source.region,
                name=row.name,
                target=row.target or text("no_target"),
            ),
            row.source,
        )
        for row in aliases
    ]
    dep_rows = [
        cited(
            text(
                "dependency",
                kind=row.kind,
                region=row.region,
                # The ARN's ':secret:' resource type looks like a credential field to
                # the privacy gate. Show the regional resource ID; it still goes through the gate.
                resource=row.resource.split(":secret:", 1)[-1]
                if row.kind == "secret"
                else row.resource,
                reference=row.reference,
                result=(
                    text("resolved", arn=row.key.arn, state=row.key.state or text("unknown"))
                    if row.key
                    else text("external" if row.external else "unresolved")
                ),
            ),
            *row.sources,
        )
        for row in dependencies
    ]
    usage_rows = [
        cited(
            text("usage_row", region=row.region, status=text(f"usage_{row.status}")), *row.sources
        )
        for row in inventory.usage
        if region in (None, row.region)
    ]
    coverage_rows = [
        cited(
            text("coverage", key=row.key, region=row.source.region, status=status(row.status)),
            row.source,
        )
        for row in inventory.coverage
    ]
    details = _pack_item_facts(
        item,
        chain(key_rows, alias_rows, dep_rows, usage_rows, (scope_row,), coverage_rows),
        heading=heading,
    )
    summary.append(_FactRow(text("details", total=1 + len(details))))
    # Show one row from each section when it fits, preferring a dependency at risk.
    dep_preview = next(
        (
            line
            for row, line in zip(dependencies, dep_rows, strict=True)
            if row.key and row.key.at_risk
        ),
        None,
    )
    for preview in chain(
        key_rows[:1], alias_rows[:1], (dep_preview or next(iter(dep_rows), None),)
    ):
        if (
            preview
            and len(heading) + sum(len(row.body) + 1 for row in (*summary, preview))
            <= _EVIDENCE_PAGE_PAYLOAD
        ):
            summary.append(preview)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_key_rotation(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    category = "customer_symmetric_key_without_rotation"
    expected = captures(read_logbook(directory))
    affected = tuple(
        row for row in _key_inventory_sources(directory, project).keys if row.rotation == "off"
    )
    if not affected:
        return
    language = resolve_project_language(project.language)
    citations = tuple(
        dict.fromkeys(
            SnapshotCitation(snapshot=source.snapshot, key=source.entry.key, region=source.region)
            for row in affected
            for source in (row.source, row.rotation_source)
        )
    )

    def guard(view):
        if captures(view) != expected or any(
            isinstance(entry, ProposedFinding)
            and entry.phase_id == "phase-7"
            and entry.category == category
            for entry in view.entries
        ):
            raise SkipProposal

    with suppress(SkipProposal):
        append(
            directory,
            {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": category,
                "phase_id": "phase-7",
                "item_id": "7.3",
                "severity": "medium",
                "title": engine_text("data.keys.finding_title", language),
                "description": engine_text(
                    "data.keys.finding_description",
                    language,
                    keys=", ".join(row.arn for row in affected),
                ),
                "citations": citations,
            },
            guard=guard,
        )


def _store_encryption_review(directory, project, item_id):
    scope = {"account_id": project.account_id, "partition": project.partition}
    captured, sources = current_account_inventory_sources(
        directory,
        **scope,
        global_keys=(DATA_STORE_REGIONS, DATA_STORE_BUCKETS),
        regional_keys=REGIONAL_DATA_STORES,
    )
    locations, _ = current_full_regional_sources(
        directory, DATA_STORE_LOCATIONS, **scope, global_key=True
    )
    inventory = data_store_inventory(captured, sources, next(iter(locations), None))
    families = SETTINGS if item_id == REST else TRANSIT_SETTINGS
    keys = [(key, kind == "s3_bucket") for kind, (key, _) in families.items()]
    keys.extend((key, False) for key in ENCRYPTION_EXTRA_KEYS[item_id])
    settings = {}
    for key, global_key in keys:
        reads, _ = current_full_regional_sources(directory, key, **scope, global_key=global_key)
        settings.update({(key, row.region): row for row in reads})
    return store_encryption(item_id, inventory, settings, project.partition)


def _store_encryption_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)
    rest = item.id == REST
    mode = "rest" if rest else "transit"

    def text(label, **values):
        return engine_text(f"data.encryption.{label}", language, **values)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source and source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    def status(value):
        return engine_text(f"compute.inventory.status.{value}", language)

    def state(value):
        return text(f"{mode}.{'on' if value is True else 'off' if value is False else 'unknown'}")

    def key_info(row):
        return text(
            "key",
            key=row.key or "—",
            manager=text(f"manager.{row.manager or 'unknown'}"),
        )

    review = _store_encryption_review(directory, project, item.id)
    selected = None if resources is None else frozenset(resources)
    visible = [
        row
        for row in review.rows
        if region in (None, row.region)
        and resource_type in (None, row.kind)
        and (selected is None or row.resource in selected)
    ]
    visible.sort(key=lambda row: (row.enabled is not False, row.kind, row.region, row.resource))
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [
        _FactRow(
            text(
                f"{mode}.summary",
                count=len(visible),
                on=sum(row.enabled is True for row in visible),
                off=sum(row.enabled is False for row in visible),
                unknown=sum(row.enabled is None for row in visible),
            )
        ),
        _FactRow(text("filters")),
        *(_FactRow(text(key)) for key in (f"{mode}.limits", "outside", f"{mode}.provisional")),
        _phase7_scope_row(directory, project, language),
    ]
    gaps = Counter(row.status for row in review.coverage if row.status in ENCRYPTION_GAPS)
    affected = sorted({row.kind for row in review.coverage if row.status in ENCRYPTION_GAPS})
    if gaps:
        counts = ", ".join(f"{status(value)}={count}" for value, count in sorted(gaps.items()))
        summary.append(_FactRow(text("gaps", counts=counts, sources=", ".join(affected))))
    unknown = sum(row.enabled is None for row in review.rows)
    unknown_regions = sum(row.region == "unknown" for row in review.rows)
    if unknown or unknown_regions:
        summary.append(_FactRow(text("unknown", count=unknown, regions=unknown_regions)))
    if rest:
        encrypted_and_defaults = chain(
            (row for row in review.rows if row.enabled is True), review.defaults
        )
        unknown_keys = sum(row.manager in (None, "unknown") for row in encrypted_and_defaults)
        if unknown_keys:
            summary.append(_FactRow(text("unknown_keys", count=unknown_keys)))
    else:
        unknown_certs = sum(
            row.kind.startswith("rds_") and (row.certificate is None or row.expires is None)
            for row in review.rows
        )
        if unknown_certs:
            summary.append(_FactRow(text("unknown_certs", count=unknown_certs)))
    viewer_rows = []
    if not rest:
        cf_key = GLOBAL_EDGE_KEYS[0]
        captures, _ = current_full_regional_sources(
            directory,
            cf_key,
            account_id=project.account_id,
            partition=project.partition,
            global_key=True,
        )
        capture = next(iter(captures), None)
        summary.append(_FactRow(text("transit.viewer_limit")))
        if capture is None or capture.status != "collected" or capture.entry is None:
            summary.append(_FactRow(text("transit.viewer_missing")))
        else:
            view = {(cf_key, "global"): (capture.entry, capture.snapshot)}
            candidates = list(cloudfront_tls_rows(view))
            selected_viewers = [
                row
                for row in candidates
                if region in (None, "global")
                and resource_type is None
                and (selected is None or row["values"]["resource"] in selected)
            ]
            summary.append(
                cited(
                    text(
                        "transit.viewer_summary",
                        count=len(selected_viewers),
                        encrypted=sum(
                            row["values"]["viewer_leg"] == "encrypted" for row in selected_viewers
                        ),
                        plaintext=sum(
                            row["values"]["viewer_leg"] == "not_encrypted"
                            for row in selected_viewers
                        ),
                        unknown=sum(
                            row["values"]["viewer_leg"] == "not_checked" for row in selected_viewers
                        ),
                    ),
                    capture,
                )
            )
            viewer_rows = [
                cited(
                    text(
                        "transit.viewer_row",
                        resource=row["values"]["resource"],
                        leg=engine_text(
                            f"exposure.edge.viewer_leg.{row['values']['viewer_leg']}", language
                        ),
                        policies=", ".join(row["values"]["viewer_policies"]) or "—",
                    ),
                    capture,
                )
                for row in selected_viewers
            ]
    if review.not_applicable and all(value is None for value in (region, resource_type, resources)):
        witnesses = [row.source for row in review.coverage if row.kind in ("regions", "s3_bucket")]
        summary.append(cited(text("not_applicable"), *witnesses))

    rows, defaults = [], []
    for row in visible:
        body = text(
            "row",
            kind=row.kind,
            region=row.region,
            resource=row.resource,
            state=state(row.enabled),
        )
        if rest and row.enabled is not False:
            body += " | " + key_info(row)
        if not rest and row.kind.startswith("rds_"):
            body += " | " + text(
                "certificate", ca=row.certificate or "—", expiry=row.expires or "—"
            )
        rows.append(cited(body, *row.sources))
    for row in review.defaults:
        if (
            region in (None, row.region)
            and resource_type in (None, "ebs_volume")
            and selected is None
        ):
            defaults.append(
                cited(
                    text(
                        "default",
                        region=row.region,
                        state=text(
                            "default.on"
                            if row.enabled is True
                            else "default.off"
                            if row.enabled is False
                            else "rest.unknown"
                        ),
                        key=key_info(row),
                    ),
                    *row.sources,
                )
            )
    if not visible and not review.not_applicable:
        summary.append(_FactRow(text("no_rows")))
    coverage = [
        cited(
            text("coverage", source=row.kind, region=row.source.region, status=status(row.status)),
            row.source,
        )
        for row in review.coverage
    ]
    details = _pack_item_facts(item, chain(rows, defaults, viewer_rows, coverage), heading=heading)
    summary.append(
        _FactRow(engine_text("data.inventory.details", language, total=1 + len(details)))
    )
    for preview in (*defaults[:1], *rows[:2]):
        if (
            len(heading) + sum(len(line.body) + 1 for line in (*summary, preview))
            <= _EVIDENCE_PAGE_PAYLOAD
        ):
            summary.append(preview)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_store_encryption_findings(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    language = resolve_project_language(project.language)
    for item_id, mode, severity in ((REST, "rest", "high"), (TRANSIT, "transit", "medium")):
        flagged = [
            row
            for row in _store_encryption_review(directory, project, item_id).rows
            if row.enabled is False
        ]
        if not flagged:
            continue
        category = f"store_encryption_{mode}"

        def guard(view, category=category):
            if captures(view) != expected or any(
                isinstance(entry, ProposedFinding)
                and entry.phase_id == "phase-7"
                and entry.category == category
                for entry in view.entries
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": category,
                    "phase_id": "phase-7",
                    "item_id": item_id,
                    "severity": severity,
                    "title": engine_text(f"data.encryption.{mode}.finding_title", language),
                    "description": _safe_text(
                        "\n".join(
                            [
                                engine_text(f"data.encryption.{mode}.finding_hint", language),
                                *(f"{row.kind} | {row.region} | {row.resource}" for row in flagged),
                            ]
                        )
                    ),
                    "citations": tuple(
                        dict.fromkeys(
                            SnapshotCitation(
                                snapshot=source.snapshot, key=source.entry.key, region=source.region
                            )
                            for row in flagged
                            for source in row.sources
                            if source.snapshot and source.entry and source.status == "collected"
                        )
                    ),
                },
                guard=guard,
            )


def _managed_secrets_review(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    full = {}
    for key in managed.ACTIONS:
        sources, _ = current_full_regional_sources(
            directory, key, **scope, global_key=key == managed.ORGANIZATION
        )
        full.update(((key, source.region), source) for source in sources)
    regions = {region for key, region in full if key == managed.SECRETS}
    return managed.managed_secrets(
        regions,
        full,
        inventory.get(
            (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
        ),
        **scope,
    )


def _managed_secrets_pages(directory, item, project, page, *, region, resource_type, resources):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.secrets.{label}", language, **values)

    def status(value):
        if value in ("absent", "not_found", "pending_deletion", "parse_error"):
            return text(value)
        return engine_text(f"compute.inventory.status.{value}", language)

    def cited(body, *sources):
        tokens = _citation_footer(
            Origin(source.snapshot, source.entry.key, source.region)
            for source in sources
            if source and source.snapshot and source.entry
        ).split()
        return _FactRow(" | ".join([_safe_text(body), *tokens]), emitted=frozenset(tokens))

    review = _managed_secrets_review(directory, project)
    selected = None if resources is None else frozenset(resources)

    def matches(source, kind, *names):
        return (
            region in (None, source.region)
            and resource_type in (None, kind)
            and (selected is None or any(name in selected for name in names if name))
        )

    secrets = [
        row
        for row in review.secrets
        if matches(row.source, "secret", row.name, row.identifier, row.arn, row.key)
    ]

    def parameter_arn(row):
        return (
            f"arn:{project.partition}:ssm:{row.source.region}:{project.account_id}:"
            f"parameter/{row.name.lstrip('/')}"
        )

    parameters = [
        row
        for row in review.parameters
        if matches(row.source, "parameter", row.name, parameter_arn(row), row.key)
    ]
    scope, organization = review.scope, review.organization
    scope_row = _phase7_scope_row(directory, project, language)
    summary = [
        _FactRow(
            text(
                "summary",
                secrets=len(secrets),
                parameters=len(parameters),
                plain=sum(row.kind in ("String", "StringList") for row in parameters),
                secure=sum(row.kind == "SecureString" for row in parameters),
            )
        ),
        _FactRow(
            text(
                "signals",
                public=sum(row.policy.public for row in secrets),
                external=sum(bool(row.policy.external) for row in secrets),
                rotation=sum(row.rotation.age_state in ("off", "overdue") for row in secrets),
            )
        ),
        *(
            _FactRow(text(label))
            for label in ("filters", "privacy", "access_limit", "rotation_limit", "usage_limit")
        ),
        scope_row,
    ]
    coverage = [
        *review.coverage,
        *(row.detail for row in review.secrets),
        *(
            managed.Coverage(managed.POLICIES, row.policy_source, row.policy.status)
            for row in review.secrets
        ),
    ]
    if organization:
        coverage.append(organization)
    gaps = defaultdict(Counter)
    for row in coverage:
        if row.status not in ("collected", "collected_empty", "absent"):
            gaps[row.key][row.status] += 1
    for key, states in sorted(gaps.items()):
        summary.append(
            _FactRow(
                text(
                    "gaps",
                    # Brackets keep source codes such as secretsmanager/secrets from
                    # looking like credential assignments. The privacy gate stays on.
                    key=f"[{key}]",
                    counts=", ".join(
                        f"{status(state)}={count}" for state, count in sorted(states.items())
                    ),
                )
            )
        )
    summary.append(
        _FactRow(
            text(
                "unknowns",
                rotation=sum(row.rotation.age_state == "unknown" for row in review.secrets),
                functions=sum(
                    row.rotation.state == "on" and row.rotation.function is None
                    for row in review.secrets
                ),
                keys=sum(row.key_status == "unknown" for row in review.secrets),
                accesses=sum(row.last_access is None for row in review.secrets),
                policies=sum(row.policy.uncertain for row in review.secrets),
            )
        )
    )
    if review.not_applicable and all(value is None for value in (region, resource_type, resources)):
        summary.append(cited(text("not_applicable"), scope.source))
    elif not secrets and not parameters:
        summary.append(_FactRow(text("no_rows")))

    def date_label(value):
        return value.isoformat().replace("+00:00", "Z") if value else text("unknown")

    def coverage_row(row):
        return cited(
            text("coverage", key=row.key, region=row.source.region, status=status(row.status)),
            row.source,
        )

    def secret_rows(row):
        rotation, policy = row.rotation, row.policy
        metadata_sources = (row.source, row.detail.source)
        identity = {"region": row.source.region, "name": row.identifier}
        key = row.key or text(row.key_status)
        if row.key and row.key_status == "default_key":
            key = text("key_default", key=key)
        if row.key_account:
            key = text("key_external", key=key, account=row.key_account)
        usage = "unused" if row.unused else "recent" if row.last_access else "unknown"
        yield cited(
            text(
                "secret",
                **identity,
                rotation=text(rotation.state),
                age=text(f"age.{rotation.age_state}"),
                interval=text("days", days=f"{rotation.interval:g}")
                if rotation.interval
                else text("unknown"),
                last=date_label(rotation.last),
                key=key,
                access=date_label(row.last_access),
                usage=text(usage),
            ),
            *metadata_sources,
        )
        yield cited(
            text(
                "function",
                **identity,
                function=rotation.function
                or text("function_missing" if rotation.function_missing else "unknown"),
            ),
            *metadata_sources,
        )
        yield cited(
            text(
                "policy",
                **identity,
                status=status(policy.status),
                public=text("shown" if policy.public else "not_shown"),
                external=len(policy.external),
                review=text("manual") if policy.uncertain else "—",
            ),
            row.source,
            row.policy_source,
            organization.source if organization else None,
        )
        for account in policy.external:
            yield cited(text("external_account", **identity, account=account), row.policy_source)
        for declaration in policy.declarations:
            yield cited(
                text(
                    "declaration",
                    **identity,
                    statement=declaration.statement,
                    effect=text(f"effect.{declaration.effect}"),
                    field=text(f"selector.{declaration.field}"),
                    value=" ".join(filter(None, (declaration.principal_type, declaration.value))),
                ),
                row.policy_source,
            )
        if row.detail.status != "collected":
            yield cited(
                text("detail_status", **identity, status=status(row.detail.status)),
                *metadata_sources,
            )

    def parameter_row(row):
        return cited(
            text(
                "parameter",
                region=row.source.region,
                name=parameter_arn(row),
                kind=text(f"type.{row.kind}"),
                key=row.key or ("—" if row.kind in ("String", "StringList") else text("unknown")),
            ),
            row.source,
        )

    secret_details = [line for row in secrets for line in secret_rows(row)]
    parameter_details = [parameter_row(row) for row in parameters]
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(
        item,
        chain(
            secret_details,
            parameter_details,
            (scope_row,),
            (coverage_row(row) for row in review.coverage),
            (coverage_row(organization),) if organization else (),
        ),
        heading=heading,
    )
    summary.append(_FactRow(text("details", total=1 + len(details))))
    for preview in chain(secret_details[:1], parameter_details[:1]):
        if (
            len(heading) + sum(len(row.body) + 1 for row in (*summary, preview))
            <= _EVIDENCE_PAGE_PAYLOAD
        ):
            summary.append(preview)
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_managed_secret_findings(directory, project):
    class SkipProposal(ValueError):
        pass

    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    view = read_logbook(directory)
    expected = captures(view)
    existing = {
        entry.category
        for entry in view.entries
        if isinstance(entry, ProposedFinding) and entry.phase_id == "phase-7"
    }
    review = _managed_secrets_review(directory, project)

    def signals():
        for row in review.secrets:
            if row.policy.public:
                yield row, "public", "", (row.source, row.policy_source)
            if row.rotation.age_state in ("off", "overdue"):
                yield row, "rotation", "", (row.source, row.detail.source)
            for account in row.policy.external:
                yield row, "external", account, (row.source, row.policy_source)

    language = resolve_project_language(project.language)
    for row, kind, account, sources in signals():
        # One stable proposal per secret and signal (and per external account).
        identity = sha256(f"{row.arn}|{account}".encode()).hexdigest()
        category = f"managed_secret_{kind}_{identity}"
        if category in existing:
            continue

        def guard(view, category=category):
            if captures(view) != expected or any(
                isinstance(entry, ProposedFinding)
                and entry.phase_id == "phase-7"
                and entry.category == category
                for entry in view.entries
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": category,
                    "phase_id": "phase-7",
                    "item_id": managed.ITEM,
                    "severity": "critical" if kind == "public" else "medium",
                    "title": engine_text(f"data.secrets.finding.{kind}.title", language),
                    "description": _safe_text(
                        "\n".join(
                            [
                                engine_text(
                                    f"data.secrets.finding.{kind}.description",
                                    language,
                                    account=account,
                                ),
                                f"{row.source.region} | {row.identifier}",
                            ]
                        )
                    ),
                    "citations": tuple(
                        dict.fromkeys(
                            SnapshotCitation(
                                snapshot=source.snapshot, key=source.entry.key, region=source.region
                            )
                            for source in sources
                            if source.snapshot and source.entry and source.status == "collected"
                        )
                    ),
                },
                guard=guard,
            )


def _credential_review(directory, project):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    sources = {}
    for key in (*(key for key, _ in credentials.SOURCES.values()), credentials.SECRETS):
        rows, _ = current_full_regional_sources(directory, key, **scope)
        sources.update(((key, row.region), row) for row in rows)
    return credentials.plaintext_credentials(
        sources,
        inventory.get(
            (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
        ),
        **scope,
    )


def _credential_marker_line(marker, language, *, compact=False):
    values = {
        "location": engine_text(f"data.credentials.source.{marker.code}", language),
        "kind": engine_text(f"data.credentials.kind.{marker.kind}", language),
        "length": marker.length,
    }
    if compact:
        return engine_text("data.credentials.marker_preview", language, **values)

    def display_location(value):
        # Facts and logbook entry reads wrap this masked text at the model boundary.
        if value is not None and _safe_text(value) == value:
            return value
        return engine_text("data.credentials.location_unavailable", language)

    resource, field, path = map(display_location, marker.location)
    return engine_text(
        "data.credentials.marker",
        language,
        **values,
        resource=resource,
        field=field,
        path=path,
    )


def _credential_proposals(view):
    return (
        entry
        for entry in view.entries
        if isinstance(entry, ProposedFinding)
        and (entry.phase_id, entry.item_id) == ("phase-7", credentials.ITEM)
    )


def _credential_key_notice(directory):
    try:
        read_credential_marker_key(directory)
    except FileNotFoundError:
        if any(_credential_proposals(read_logbook(directory))):
            return "key_lost"
    except OSError:
        return "key_repair"
    return None


def _credential_pages(directory, item, project, page, *, region, resource_type):
    language = resolve_project_language(project.language)

    def text(label, **values):
        return engine_text(f"data.credentials.{label}", language, **values)

    def status(value):
        return engine_text(f"compute.inventory.status.{value}", language)

    def cited(body, source):
        if source and source.snapshot and source.entry:
            token = _citation_footer([Origin(source.snapshot, source.entry.key, source.region)])
            return _FactRow(f"{body} | {token.strip()}", emitted=frozenset(token.split()))
        return _FactRow(body)

    review = _credential_review(directory, project)
    markers = [
        marker
        for marker in review.markers
        if region in (None, marker.source.region) and resource_type in (None, marker.code)
    ]
    marker_rows = [
        cited(_credential_marker_line(marker, language), marker.source) for marker in markers
    ]
    marker_counts = Counter(marker.code for marker in markers)
    coverage_by_code = defaultdict(Counter)
    limits = Counter()
    for row in review.coverage:
        coverage_by_code[row.code][row.status] += 1
        limits.update(dict(row.limits))
    gaps = Counter(row.status for row in review.coverage if row.status != "collected")
    manager_gaps = Counter(
        row.status
        for row in review.manager_coverage
        if row.status not in ("collected", "collected_empty")
    )

    def counts(states):
        return ", ".join(f"{status(state)}={count}" for state, count in sorted(states.items()))

    scope_row = _phase7_scope_row(directory, project, language)
    manager_status = {"present": "collected", "empty": "collected_empty"}.get(review.manager_state)
    manager_source = next(
        (row.source for row in review.manager_coverage if row.status == manager_status), None
    )
    known = [row for row in review.coverage if row.source.region != "unknown"]
    incomplete = sum(row.status != "collected" for row in known)
    scope_verified = review.scope.status == "collected"
    if incomplete or not scope_verified:
        coverage = text("incomplete", unread=incomplete, total=len(known))
        if not scope_verified:
            coverage += " " + text("scope_unverified")
    else:
        coverage = text("complete")
    summary = [
        _FactRow(text("summary_one" if len(markers) == 1 else "summary", count=len(markers))),
        _FactRow(coverage),
        *(
            _FactRow(text(label))
            for label in (
                "filters",
                "privacy",
                "ordinals",
                "outside",
                "never",
                "read_limits",
                "signals",
            )
        ),
        _FactRow(text("review_limits", cap=credentials.MARKERS_PER_SOURCE_REGION)),
        scope_row,
        cited(text(f"manager.{review.manager_state}"), manager_source),
    ]
    if notice := _credential_key_notice(directory):
        summary.append(_FactRow(text(notice)))
    if manager_gaps:
        summary.append(_FactRow(text("manager_gaps", counts=counts(manager_gaps))))
    summary.append(_FactRow(text("coverage_summary")))
    for code, states in coverage_by_code.items():
        summary.append(
            _FactRow(
                text(
                    "by_source",
                    code=code,
                    read=states["collected"],
                    partial=states["partial"],
                    unread=states.total() - states["collected"] - states["partial"],
                    matched=marker_counts[code],
                )
            )
        )
    if gaps:
        summary.append(_FactRow(text("gaps", counts=counts(gaps))))

    def limit_lines(counts):
        if "oversized_values" in counts or "reserved_parameter_names" in counts:
            yield text(
                "partial",
                oversized_values=counts.get("oversized_values", 0),
                reserved_parameter_names=counts.get("reserved_parameter_names", 0),
            )
        if omitted := counts.get("markers_omitted"):
            yield text(
                "marker_omitted" if omitted == 1 else "markers_omitted",
                count=omitted,
                cap=credentials.MARKERS_PER_SOURCE_REGION,
            )

    summary.extend(_FactRow(line) for line in limit_lines(limits))

    def coverage_row(row):
        body = text(
            "coverage",
            source=text(f"source.{row.code}"),
            region=status("unknown") if row.source.region == "unknown" else row.source.region,
            status=status(row.status),
        )
        return cited(" | ".join((body, *limit_lines(dict(row.limits)))), row.source)

    heading = f"{item.id} | {get_item_title(item.id, language)}"
    details = _pack_item_facts(
        item,
        chain(
            marker_rows,
            (scope_row,),
            map(coverage_row, (*review.coverage, *review.manager_coverage)),
        ),
        heading=heading,
    )
    summary.append(_FactRow(text("details", total=len(details) + 1)))
    # Reserve room for the page label and wrapper. Keep a cited preview even when
    # the coverage limits leave too little room for a full location.
    remaining = _EVIDENCE_PAGE_LIMIT - 192 - len(heading)
    remaining -= sum(len(row.body) + 1 for row in summary)
    for marker, row in zip(markers[:2], marker_rows[:2], strict=True):
        if len(row.body) + 1 > remaining:
            row = cited(_credential_marker_line(marker, language, compact=True), marker.source)
        if len(row.body) + 1 > remaining:
            break
        summary.append(row)
        remaining -= len(row.body) + 1
    return _render_item_page(
        item, [summary, *details], page, project.account_id, heading=heading, language=language
    )


def _propose_credential_findings(directory, project):
    def captures(view):
        return tuple(entry for entry in view.entries if isinstance(entry, SnapshotCollected))

    expected = captures(read_logbook(directory))
    markers = _credential_review(directory, project).markers
    language = resolve_project_language(project.language)
    notice = None

    def batch(view):
        nonlocal notice
        if captures(view) != expected:
            return
        existing = {entry.category for entry in _credential_proposals(view)}
        try:
            # Cleanup, key creation and proposal deduplication share the logbook writer lock.
            clean_stale_credential_keys(directory)
            try:
                key = read_credential_marker_key(directory)
            except FileNotFoundError:
                if existing:
                    notice = "key_lost"
                    return
                if not markers:
                    return
                key = create_credential_marker_key(directory)
        except OSError:
            notice = "key_repair"
            return
        for marker in markers:
            category = marker.category(key)
            if category in existing:
                continue
            existing.add(category)
            source = marker.source
            yield {
                "type": "proposed_finding",
                "origin": "engine_proposed",
                "category": category,
                "phase_id": "phase-7",
                "item_id": credentials.ITEM,
                "severity": "high",
                "title": engine_text("data.credentials.finding_title", language),
                "description": "\n".join(
                    (
                        engine_text("data.credentials.finding_description", language),
                        _credential_marker_line(marker, language),
                    )
                ),
                "citations": (
                    SnapshotCitation(
                        snapshot=source.snapshot, key=source.entry.key, region=source.region
                    ),
                ),
            }

    append_proposals(directory, batch)
    return engine_text(f"data.credentials.{notice}", language) if notice else None


_DETECTION_TYPES = {
    detection.COVERAGE_ITEM: (
        "guardduty",
        "securityhub",
        "config",
        "config_delivery",
        "config_aggregator",
    ),
    detection.FINDINGS_ITEM: ("guardduty", "securityhub", "config_rules"),
}
_DETECTION_CATEGORY = "detection_service_off"
_DETECTION_STATES = {"enabled", "not_enabled", "unknown", "not_configured", "delivering", "failing"}


def _detection_sources(directory, project, keys):
    scope = {"account_id": project.account_id, "partition": project.partition}
    _, inventory = current_account_inventory_sources(
        directory, **scope, global_keys=(DATA_STORE_REGIONS,), regional_keys=()
    )
    sources = {}
    for key in keys:
        rows, _ = current_full_regional_sources(directory, key, **scope)
        sources.update(((key, row.region), row) for row in rows)
    region_source = inventory.get(
        (DATA_STORE_REGIONS, "global"), RegionalCaptureEvidence("global", "not_collected")
    )
    confirmed = current_full_capture_regions(directory, **scope)
    return sources, region_source, confirmed


def _present(src, *keys):
    """Saved sources for the given keys in one region; absent keys are simply not cited."""
    return [src[key] for key in keys if key in src]


def _detection_text(language):
    def text(key, **values):
        return engine_text(f"detection.{key}", language, **values)

    return text


def _detection_label(text, key):
    return text(f"state.{key}") if key in _DETECTION_STATES else text(f"status.{key}")


def _detection_pairs(pairs, text):
    shown = [f"{label}={count}" for label, count in pairs if count]
    return ", ".join(shown) if shown else text("none")


def _detection_coverage_rows(review, region, resource_type, text):
    rows = []
    for current in review.regions:
        if region not in (None, current.region):
            continue
        src = current.sources

        if resource_type in (None, "guardduty"):
            features = ", ".join(current.guard[1]) or text("none")
            body = text(
                "row.guard",
                region=current.region,
                state=_detection_label(text, current.guard[0]),
                features=features,
            )
            rows.append(_discovery_cited(body, *_present(src, detection.GUARD)))
        if resource_type in (None, "securityhub"):
            body = text(
                "row.hub",
                region=current.region,
                state=_detection_label(text, current.hub[0]),
                ready=current.hub[1],
            )
            rows.append(_discovery_cited(body, *_present(src, detection.HUB)))
        if resource_type in (None, "config"):
            body = text(
                "row.recorder",
                region=current.region,
                state=_detection_label(text, current.recorder),
            )
            rows.append(_discovery_cited(body, *_present(src, detection.RECORDERS)))
        if resource_type in (None, "config_delivery"):
            body = text(
                "row.delivery",
                region=current.region,
                state=_detection_label(text, current.delivery[0]),
                channels=current.delivery[1],
            )
            rows.append(_discovery_cited(body, *_present(src, detection.DELIVERY)))
        if resource_type in (None, "config_aggregator"):
            body = text(
                "row.aggregator",
                region=current.region,
                count=current.aggregators[0],
                all_regions=text("yes" if current.aggregators[1] else "no"),
            )
            rows.append(_discovery_cited(body, *_present(src, detection.AGGREGATORS)))
        if resource_type is None:
            resources = (
                text("row.resources_count", count=current.resources)
                if current.resources
                else text("row.resources_none")
            )
            if current.resources is None:
                resources = text("status.unknown")
            rows.append(
                _discovery_cited(
                    text("row.resources", region=current.region, state=resources),
                    *_present(src, *detection.RESOURCE_KEYS),
                )
            )
            for key, status in current.limits:
                rows.append(
                    _FactRow(
                        text(
                            "row.limit",
                            region=current.region,
                            evidence=key,
                            status=_detection_label(text, status),
                        )
                    )
                )
    return rows


def _detection_findings_rows(review, region, resource_type, text):
    rows = []
    for current in review.regions:
        if region not in (None, current.region):
            continue
        src = current.sources

        if resource_type in (None, "guardduty") and current.guard is not None:
            detectors, counts = current.guard
            body = text(
                "row.findings_guard",
                region=current.region,
                detectors=detectors,
                counts=_detection_pairs(counts, text),
            )
            rows.append(_discovery_cited(body, *_present(src, detection.GUARD_STATS)))
        if resource_type in (None, "securityhub") and current.hub_open is not None:
            body = text(
                "row.findings_hub",
                region=current.region,
                open=_detection_pairs(current.hub_open, text),
                high_ages=_detection_pairs(current.hub_open_high_ages, text),
                types=_detection_pairs(current.hub_types, text),
                workflows=_detection_pairs(current.hub_workflows, text),
                ages=_detection_pairs(current.hub_ages, text),
            )
            rows.append(_discovery_cited(body, *_present(src, detection.FINDINGS)))
        if resource_type in (None, "config_rules") and current.rules is not None:
            body = text(
                "row.findings_rules",
                region=current.region,
                counts=_detection_pairs(current.rules, text),
            )
            rows.append(_discovery_cited(body, *_present(src, detection.RULES)))
        if resource_type is None:
            for key, status in current.limits:
                rows.append(
                    _FactRow(
                        text(
                            "row.limit",
                            region=current.region,
                            evidence=key,
                            status=_detection_label(text, status),
                        )
                    )
                )
    return rows


def _detection_tail(item, heading, summary, details, preview, language, page, project):
    text = _detection_text(language)
    detail_pages = _pack_item_facts(item, details, heading=heading, compact=True) if details else []
    if detail_pages:
        summary.append(_FactRow(text("details", total=1 + len(detail_pages))))

    def size(rows):
        return len(heading) + sum(len(row.body) + 1 for row in rows)

    for row in preview:
        if size([*summary, row]) > _EVIDENCE_PAGE_PAYLOAD:
            break
        summary.append(row)
    return _render_item_page(
        item, [summary, *detail_pages], page, project.account_id, heading=heading, language=language
    )


def _detection_pages(directory, item, project, page, *, region, resource_type):
    language = resolve_project_language(project.language)
    text = _detection_text(language)
    coverage = item.id == detection.COVERAGE_ITEM
    keys = (
        (*detection.COVERAGE_KEYS, *detection.RESOURCE_KEYS) if coverage else detection.FINDING_KEYS
    )
    sources, scope, confirmed = _detection_sources(directory, project, keys)
    if coverage:
        review = detection.detection_coverage(sources, scope, confirmed=confirmed)
        rows = _detection_coverage_rows(review, region, resource_type, text)
        summary_text = text(
            "coverage.summary_in_scope",
            regions=len(review.regions),
            guard=sum(1 for current in review.regions if current.guard[0] == "enabled"),
            hub=sum(1 for current in review.regions if current.hub[0] == "enabled"),
            recorder=sum(1 for current in review.regions if current.recorder == "enabled"),
            gaps=sum(
                1 for current in review.regions if current.resources and current.off_services()
            ),
        )
        filters, limits = text("coverage.filters"), text("coverage.limits")
    else:
        review = detection.detection_findings(sources, scope, confirmed=confirmed)
        rows = _detection_findings_rows(review, region, resource_type, text)
        open_high = sum(
            count
            for current in review.regions
            for label, count in (current.hub_open or ())
            if label in ("CRITICAL", "HIGH")
        )
        open_high += sum(
            count
            for current in review.regions
            for label, count in (current.guard[1] if current.guard else ())
            if label in ("CRITICAL", "HIGH")
        )
        noncompliant = sum(
            count
            for current in review.regions
            for label, count in (current.rules or ())
            if label == "NON_COMPLIANT"
        )
        summary_text = text(
            "findings.summary", rows=len(rows), high=open_high, noncompliant=noncompliant
        )
        filters, limits = text("findings.filters"), text("findings.limits")
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = [_FactRow(summary_text), _FactRow(filters), _FactRow(limits)]
    summary.extend(_scope_rows(_logsrc_text(language), review.regions, review.out_of_scope))
    if not rows:
        summary.append(_FactRow(text("no_rows")))
    return _detection_tail(item, heading, summary, rows, rows[:2], language, page, project)


def _propose_detection_gaps(directory, project):
    """Append one provisional medium finding per region with a service off and resources."""

    class SkipProposal(ValueError):
        pass

    sources, scope, confirmed = _detection_sources(
        directory, project, (*detection.COVERAGE_KEYS, *detection.RESOURCE_KEYS)
    )
    review = detection.detection_coverage(sources, scope, confirmed=confirmed)
    language = resolve_project_language(project.language)
    text = _detection_text(language)
    for current in review.regions:
        off = current.off_services()
        if not off or not current.resources:
            continue
        services = ", ".join(detection.SERVICES[name] for name in off)
        description = text(
            "proposal.row", region=current.region, services=services, count=current.resources
        )
        citations = tuple(
            dict.fromkeys(
                SnapshotCitation(
                    snapshot=source.snapshot, key=source.entry.key, region=source.region
                )
                for source in current.sources.values()
                if source.snapshot and source.entry
            )
        )

        def guard(view, description=description):
            if any(
                isinstance(entry, ProposedFinding)
                and entry.phase_id == "phase-9"
                and entry.category == _DETECTION_CATEGORY
                and entry.description == description
                for entry in view.entries
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": _DETECTION_CATEGORY,
                    "phase_id": "phase-9",
                    "item_id": detection.COVERAGE_ITEM,
                    "severity": "medium",
                    "title": text("proposal.title"),
                    "description": description,
                    "citations": citations,
                },
                guard=guard,
            )


def _service_topic_state(data, token, topic_token):
    """Only a complete, well-formed SNS region can prove an absent subscription."""
    if not isinstance(data, (list, tuple)) or not isinstance(token, str) or len(token) != 64:
        return None
    matches = []
    for row in data:
        if not isinstance(row, Mapping) or not isinstance(row.get("TopicArn"), str):
            return None
        if topic_token(row["TopicArn"]) == token:
            matches.append(row)
    if len(matches) > 1:
        return None
    if not matches:
        return "unconfirmed"
    subscriptions = matches[0].get("Subscriptions")
    if not isinstance(subscriptions, (list, tuple)):
        return None
    for sub in subscriptions:
        if (
            not isinstance(sub, Mapping)
            or sub.get("State") not in ("confirmed", "pending", "unknown")
            or not isinstance(sub.get("Protocol"), str)
            or type(sub.get("Count")) is not int
            or sub["Count"] < 1
        ):
            return None
    return (
        "confirmed" if any(sub["State"] == "confirmed" for sub in subscriptions) else "unconfirmed"
    )


def _service_event_pages(directory, item, project, page, *, region, resource_type):
    from drystone.collect.aws.directory_event_topics import KEY as DS_KEY
    from drystone.collect.aws.rds_event_subscriptions import KEY, topic_token

    language = resolve_project_language(project.language)
    es = language == "es"
    sources, scope, confirmed = _detection_sources(
        directory, project, (KEY, DS_KEY, alert_chain.TOPICS)
    )
    from drystone.facts.data_store_inventory import confirmed_region_scope, enabled_region_coverage

    captured = {r for _, r in sources}
    if confirmed:
        enabled, status, outside = confirmed_region_scope(scope, confirmed)
    else:
        enabled, status = enabled_region_coverage(scope, captured)
        outside = ()
    regions = sorted(enabled | captured)
    rows = []
    limits = []
    counts = {"total": 0, "confirmed": 0, "unconfirmed": 0, "external": 0, "unchecked": 0}
    ds_counts = {
        "regions_with_directories": 0,
        "total": 0,
        "confirmed": 0,
        "unconfirmed": 0,
        "external": 0,
        "unchecked": 0,
    }
    if status != "collected":
        limits.append(("global", "inventory/regions", status))
    for current in regions:
        event = sources.get((KEY, current))
        sns = sources.get((alert_chain.TOPICS, current))
        if (
            event is None
            or event.status != "collected"
            or not event.entry
            or not isinstance(event.entry.data, (list, tuple))
        ):
            limits.append((current, KEY, event.status if event else "not_collected"))
            continue
        for observation in event.entry.data:
            if not isinstance(observation, Mapping):
                limits.append((current, KEY, "malformed"))
                continue
            counts["total"] += 1
            if observation.get("topic") == "external":
                state = "external"
            elif (
                sns is None
                or sns.status != "collected"
                or not sns.entry
                or not isinstance(sns.entry.data, (list, tuple))
            ):
                state = "unchecked"
                limits.append((current, alert_chain.TOPICS, sns.status if sns else "not_collected"))
            else:
                state = _service_topic_state(
                    sns.entry.data, observation.get("topic_token"), topic_token
                )
                if state is None:
                    state = "unchecked"
                    limits.append((current, alert_chain.TOPICS, "malformed"))
            counts[state] += 1
            if region not in (None, current) or resource_type not in (
                None,
                observation.get("source_type"),
            ):
                continue
            label = {
                "confirmed": "confirmada" if es else "confirmed",
                "unconfirmed": "sin confirmación" if es else "no confirmed subscription",
                "external": "externo" if es else "external",
                "unchecked": "sin comprobar" if es else "not checked",
            }[state]
            body = (
                f"{current}: {'activo' if observation.get('enabled') else 'inactivo'}"
                if es
                else f"{current}: {'enabled' if observation.get('enabled') else 'disabled'}"
            )
            topic_label = (
                observation.get("topic_account_id") or observation.get("topic_alias")
                if state == "external"
                else ("propio" if es else "own")
            )
            body += (
                f"; {observation.get('source_type')}; {observation.get('source_count')} "
                f"{'orígenes' if es else 'sources'}; "
                f"{', '.join(observation.get('categories', []))}; {topic_label}; {label}"
            )
            rows.append(
                _discovery_cited(
                    body, *([event, sns] if state in ("confirmed", "unconfirmed") else [event])
                )
            )
    for current in regions:
        event = sources.get((DS_KEY, current))
        sns = sources.get((alert_chain.TOPICS, current))
        if (
            event is None
            or event.status != "collected"
            or not event.entry
            or not isinstance(event.entry.data, Mapping)
        ):
            limits.append((current, DS_KEY, event.status if event else "not_collected"))
            continue
        data = event.entry.data
        if not isinstance(data.get("has_directories"), bool) or not isinstance(
            data.get("topics"), (list, tuple)
        ):
            limits.append((current, DS_KEY, "malformed"))
            continue
        ds_counts["regions_with_directories"] += int(data["has_directories"])
        if (
            not data["has_directories"]
            and region in (None, current)
            and resource_type in (None, "directory")
        ):
            rows.append(
                _discovery_cited(
                    f"{current}: " + ("sin directorios" if es else "no directories"), event
                )
            )
        for observation in data["topics"]:
            if not isinstance(observation, Mapping):
                limits.append((current, DS_KEY, "malformed"))
                continue
            ds_counts["total"] += 1
            if observation.get("topic") == "external":
                state = "external"
            elif (
                sns is None
                or sns.status != "collected"
                or not sns.entry
                or not isinstance(sns.entry.data, (list, tuple))
            ):
                state = "unchecked"
                limits.append((current, alert_chain.TOPICS, sns.status if sns else "not_collected"))
            else:
                state = _service_topic_state(
                    sns.entry.data, observation.get("topic_token"), topic_token
                )
                if state is None:
                    state = "unchecked"
                    limits.append((current, alert_chain.TOPICS, "malformed"))
            ds_counts[state] += 1
            if region not in (None, current) or resource_type not in (None, "directory"):
                continue
            label = {
                "confirmed": "confirmada" if es else "confirmed",
                "unconfirmed": "sin confirmación" if es else "no confirmed subscription",
                "external": "externo" if es else "external",
                "unchecked": "sin comprobar" if es else "not checked",
            }[state]
            body = (
                f"{current}: Directory Service; "
                + ("activo" if observation.get("enabled") else "inactivo")
                if es
                else f"{current}: Directory Service; "
                + ("enabled" if observation.get("enabled") else "disabled")
            )
            topic_label = (
                observation.get("topic_account_id") or observation.get("topic_alias")
                if state == "external"
                else ("propio" if es else "own")
            )
            body += f"; {topic_label}; {label}"
            rows.append(
                _discovery_cited(
                    body, *([event, sns] if state in ("confirmed", "unconfirmed") else [event])
                )
            )
    for current, key, state in dict.fromkeys(limits):
        rows.append(_FactRow(f"{current}: {key}: {state} ({'límite' if es else 'limit'})"))
    labels = (
        {
            "regions_with_directories": "regiones_con_directorios",
            "total": "total",
            "confirmed": "confirmadas",
            "unconfirmed": "sin_confirmación",
            "external": "externas",
            "unchecked": "sin_comprobar",
        }
        if es
        else {}
    )
    summary = [
        _FactRow(
            ("Notificaciones RDS" if es else "RDS notifications")
            + ": "
            + ", ".join(f"{labels.get(key, key)}={value}" for key, value in counts.items())
        ),
        _FactRow(
            ("Directory Service: " if not es else "Servicio de directorio: ")
            + ", ".join(f"{labels.get(key, key)}={value}" for key, value in ds_counts.items())
        ),
        _FactRow(
            "Filtros: región exacta y tipo de origen (directory para Directory Service)."
            if es
            else "Filters: exact region and source type (directory for Directory Service)."
        ),
        _FactRow("Límites: " if es else "Limits: " + ""),
    ]
    summary[-1] = _FactRow(
        ("Límites: " if es else "Limits: ")
        + (
            "; ".join(f"{r}: {key}: {s}" for r, key, s in dict.fromkeys(limits))
            or ("ninguno" if es else "none")
        )
    )
    summary.extend(_scope_rows(_logsrc_text(language), regions, outside))
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    return _detection_tail(item, heading, summary, rows, [], language, page, project)


_ALERT_ITEMS = (alert_chain.ITEM_ALARMS, alert_chain.ITEM_TOPICS, alert_chain.ITEM_LEAD)
_ALERT_STATUSES = ("not_collected", "access_denied", "error", "malformed", "service_disabled")


def _alert_text(language):
    def text(key, **values):
        return engine_text(f"alert.{key}", language, **values)

    return text


def _alert_status(text, status):
    return text(f"status.{status}") if status in _ALERT_STATUSES else text("status.unknown")


def _alert_limit_rows(review, region, text):
    return [
        _FactRow(
            text(
                "row.limit",
                region=current,
                evidence=key,
                status=_alert_status(text, status),
            )
        )
        for current, key, status in review.limits
        if region in (None, current)
    ]


def _alert_family_rows(review, region, family, text):
    rows = _alert_limit_rows(review, region, text) if family is None else []
    limited = {current for current, _, _ in review.limits}
    for current_region in review.regions:
        if region not in (None, current_region):
            continue
        src = {
            key: review.sources[key, current_region]
            for key in alert_chain.CHAIN_KEYS
            if (key, current_region) in review.sources
        }
        for name in alert_chain.FAMILIES:
            if family not in (None, name):
                continue
            label = text(f"family.{name}")
            found = [c for c in review.chains if c.region == current_region and c.family == name]
            if not found and current_region not in limited:
                rows.append(
                    _discovery_cited(
                        text("row.family_missing", family=label, region=current_region),
                        *_present(src, alert_chain.FILTERS),
                    )
                )
            for item_chain in found:
                root = text("yes" if item_chain.root else "no")
                rows.append(
                    _discovery_cited(
                        text("row.pattern", family=label, region=current_region, root=root),
                        *_present(src, alert_chain.FILTERS),
                    )
                )
                rows.append(
                    _discovery_cited(
                        text(
                            "row.alarm",
                            family=label,
                            region=current_region,
                            state=text(f"alarm.{item_chain.alarm}"),
                        ),
                        *_present(src, alert_chain.ALARMS),
                    )
                )
                rows.append(
                    _discovery_cited(
                        text(
                            "row.action",
                            family=label,
                            region=current_region,
                            action=text(f"action.{item_chain.action}"),
                            covered=text("yes" if item_chain.covered else "no"),
                        ),
                        *_present(src, alert_chain.ALARMS),
                    )
                )
                if item_chain.action == "topic":
                    rows.append(
                        _discovery_cited(
                            text(
                                "row.subscription",
                                family=label,
                                region=current_region,
                                confirmed_label=text("count.confirmed"),
                                confirmed=item_chain.confirmed,
                                pending_label=text("count.pending"),
                                pending=item_chain.pending,
                            ),
                            *_present(src, alert_chain.TOPICS),
                        )
                    )
                    for topic in review.topics:
                        if topic.region != current_region or topic.arn not in item_chain.topic_arns:
                            continue
                        for dest_body in _destination_bodies(topic, text):
                            rows.append(
                                _discovery_cited(dest_body, *_present(src, alert_chain.TOPICS))
                            )
    return rows


def _destination_bodies(topic, text):
    """One body per saved subscription destination of a topic, in saved order."""
    bodies = []
    for protocol, state, destination in topic.destinations:
        label = (
            text(f"count.{state}")
            if state in ("confirmed", "pending")
            else text("destination.unknown")
        )
        bodies.append(
            text(
                "row.destination",
                region=topic.region,
                name=topic.name,
                protocol=protocol,
                state=label,
                destination=destination if destination is not None else text("destination.none"),
            )
        )
    return bodies


def _alert_topic_rows(review, region, text):
    rows = _alert_limit_rows(review, region, text)
    for topic in review.topics:
        if region not in (None, topic.region):
            continue
        flags = []
        if topic.confirmed == 0:
            flags.append(text("topic.none"))
        elif topic.confirmed == 1 and topic.links:
            flags.append(text("topic.single"))
        if not topic.links:
            flags.append(text("topic.unlinked"))
        body = text(
            "row.topic",
            region=topic.region,
            name=topic.name,
            confirmed_label=text("count.confirmed"),
            confirmed=topic.confirmed,
            pending_label=text("count.pending"),
            pending=topic.pending,
            links=topic.links,
            flags=", ".join(flags),
        )
        rows.append(_discovery_cited(body, topic.source) if topic.source else _FactRow(body))
        for dest_body in _destination_bodies(topic, text):
            rows.append(
                _discovery_cited(dest_body, topic.source) if topic.source else _FactRow(dest_body)
            )
    for current, count in review.outside.items():
        if region not in (None, current):
            continue
        alarm_source = review.sources.get((alert_chain.ALARMS, current))
        rows.append(
            _discovery_cited(
                text("row.outside", region=current, count=count),
                *([alarm_source] if alarm_source else []),
            )
        )
    return rows


def _alert_lead_rows(review, text):
    topics = len(review.topics)
    confirmed = sum(1 for topic in review.topics if topic.confirmed)
    chains = sum(1 for chain in review.chains if chain.covered)
    cited = [source for source in review.sources.values() if source.snapshot and source.entry]
    return [
        _discovery_cited(
            text("lead.summary"),
            *cited,
        ),
        _discovery_cited(
            text("lead.counts", confirmed=confirmed, topics=topics, chains=chains),
            *cited,
        ),
    ]


def _alert_pages(directory, item, project, page, *, region, resource_type):
    language = resolve_project_language(project.language)
    text = _alert_text(language)
    sources, scope, confirmed = _detection_sources(directory, project, alert_chain.CHAIN_KEYS)
    review = alert_chain.alert_chains(
        sources,
        scope,
        account_id=project.account_id,
        partition=project.partition,
        confirmed=confirmed,
    )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    if item.id == alert_chain.ITEM_ALARMS:
        covered = {chain.family for chain in review.chains if chain.covered}
        summary_rows = [
            _FactRow(
                text(
                    "summary.alarm",
                    covered=len(covered),
                    total=len(alert_chain.FAMILIES),
                    root=text("yes" if any(c.root and c.covered for c in review.chains) else "no"),
                    logging=text(
                        "yes" if any(c.trail and c.covered for c in review.chains) else "no"
                    ),
                    reach=sum(1 for chain in review.chains if chain.reaches_confirmed),
                )
            ),
            _FactRow(text("filters.alarm")),
            _FactRow(text("limits.alarm")),
            _FactRow(text("limits.negated")),
        ]
        if any(chain.unverifiable for chain in review.chains):
            summary_rows.append(_FactRow(text("limits.unverified")))
        rows = _alert_family_rows(review, region, resource_type, text)
    elif item.id == alert_chain.ITEM_TOPICS:
        summary_rows = [
            _FactRow(
                text(
                    "summary.topic",
                    topics=len(review.topics),
                    confirmed=sum(1 for topic in review.topics if topic.confirmed),
                    none=sum(1 for topic in review.topics if not topic.confirmed),
                    single=sum(
                        1 for topic in review.topics if topic.confirmed == 1 and topic.links
                    ),
                    outside=sum(review.outside.values()),
                )
            ),
            _FactRow(text("filters.topic")),
            _FactRow(text("limits.topic")),
        ]
        rows = _alert_topic_rows(review, region, text)
    else:
        summary_rows = [
            _FactRow(text("lead.notice")),
            _FactRow(text("filters.lead")),
            _FactRow(text("limits.lead")),
        ]
        rows = _alert_lead_rows(review, text)
    summary_rows.extend(_scope_rows(_logsrc_text(language), review.regions, review.out_of_scope))
    if not rows:
        summary_rows.append(_FactRow(text("no_rows")))
    return _detection_tail(item, heading, summary_rows, rows, rows[:2], language, page, project)


def _propose_alert_chain_gaps(directory, project):
    """Append one provisional medium finding per uncovered target, only with complete evidence."""

    class SkipProposal(ValueError):
        pass

    sources, scope, confirmed = _detection_sources(directory, project, alert_chain.CHAIN_KEYS)
    review = alert_chain.alert_chains(
        sources,
        scope,
        account_id=project.account_id,
        partition=project.partition,
        confirmed=confirmed,
    )
    language = resolve_project_language(project.language)
    text = _alert_text(language)
    citations = tuple(
        dict.fromkeys(
            SnapshotCitation(snapshot=source.snapshot, key=source.entry.key, region=source.region)
            for source in review.sources.values()
            if source.snapshot and source.entry
        )
    )
    for target, reason in alert_chain.proposed_gaps(review):
        description = text(f"proposal.{reason}", target=text(f"target.{target}"))

        def guard(view, description=description):
            if any(
                isinstance(entry, ProposedFinding)
                and entry.phase_id == "phase-9"
                and entry.category == alert_chain.CATEGORY
                and entry.description == description
                for entry in view.entries
            ):
                raise SkipProposal

        with suppress(SkipProposal):
            append(
                directory,
                {
                    "type": "proposed_finding",
                    "origin": "engine_proposed",
                    "category": alert_chain.CATEGORY,
                    "phase_id": "phase-9",
                    "item_id": alert_chain.ITEM_ALARMS,
                    "severity": "medium",
                    "title": text("proposal.title", target=text(f"target.{target}")),
                    "description": description,
                    "citations": citations,
                },
                guard=guard,
            )


def recorded_region_scope(view: LogbookView) -> tuple[ScopeDecision, tuple[str, ...]] | None:
    """Find the latest active region-confirmation decision, not a generic scope note."""
    for current in reversed(view.by_type("scope_decision")):
        entry = current.entry
        if current.retracted or not isinstance(entry, ScopeDecision) or entry.origin != "auditor":
            continue
        # The region dialog saves this format before writing the full snapshot.
        prefix = "Confirmed regions: "
        if entry.text.startswith(prefix):
            names, suffix, _ = entry.text.removeprefix(prefix).partition(". Added: ")
            regions = tuple(names.split(", "))
            if suffix and all(AWS_REGION.fullmatch(region) for region in regions):
                return entry, regions
    return None


def region_scope_guidance(view: LogbookView, language: str) -> tuple[str, ...]:
    if (scope := recorded_region_scope(view)) is None:
        return (engine_text("region_scope.confirm", language),)
    decision, regions = scope
    reason = engine_text("region_scope.reason", language, decision=decision.id)
    return (
        engine_text("region_scope.conclusion", language, regions=", ".join(regions)),
        engine_text("region_scope.propose", language, reason=reason),
    )


def _region_scope_pages(directory, item, project, page, logbook):
    language = resolve_project_language(project.language)
    rows = [_FactRow(line) for line in region_scope_guidance(logbook, language)]
    if (scope := recorded_region_scope(logbook)) is not None:
        _, confirmed = scope
        _, sources = current_account_inventory_sources(
            directory,
            account_id=project.account_id,
            partition=project.partition,
            global_keys=(),
            regional_keys=tuple(ref.key for ref in item.evidence if ref.key != "inventory/regions"),
        )
        counts = observed_outside_region_counts(
            (source.entry for source in sources.values() if source.entry is not None), confirmed
        )
        if counts:
            rows.append(_FactRow(engine_text("region_scope.question", language)))
            rows.extend(
                _FactRow(engine_text("region_scope.outside", language, region=region, count=count))
                for region, count in counts.items()
            )
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    pages = _pack_item_facts(item, rows, heading=heading)
    return _render_item_page(
        item, pages, page, project.account_id, heading=heading, language=language
    )


def _inventory_item_pages(item, view, project, page, *, region, resource_type):
    """Keep inventory counts and coverage independently citable and bounded."""
    language = resolve_project_language(project.language)

    def text(en, es):
        return en if language == "en" else es

    entries = sorted(
        (
            (key, place, entry, snapshot)
            for (key, place), (entry, snapshot) in view.items()
            if key.startswith("inventory/") and key != "inventory/regions"
        ),
        key=lambda row: (row[1], row[0]),
    )
    regions = view.get(("inventory/regions", "global"))
    if regions is None:
        return _wrapped(
            _FACT_SOURCE,
            text(
                "Limit: region inventory unavailable.",
                "Límite: inventario de regiones no disponible.",
            ),
        )
    if region is not None and region not in {place for _, place, _, _ in entries} | {"global"}:
        return _wrapped(_FACT_SOURCE, text("No matching region.", "No hay región coincidente."))
    if resource_type is not None and resource_type not in {
        key.removeprefix("inventory/") for key, _, _, _ in entries
    }:
        return _wrapped(
            _FACT_SOURCE, text("No matching resource type.", "No hay tipo de recurso coincidente.")
        )
    proposal = run_fact("drystone.facts.inventory:propose_inventory", get_phase("phase-1"), view)
    selected = [
        (key, place, entry, snapshot)
        for key, place, entry, snapshot in entries
        if (region is None or region == place)
        and (resource_type is None or resource_type == key.removeprefix("inventory/"))
    ]
    limits = [
        (key, place, entry.status.value)
        for key, place, entry, _ in entries
        if entry.status.value != "collected"
    ]
    heading = f"{item.id} | {get_item_title(item.id, language)}"
    summary = _FactRow(
        text("Inventory: ", "Inventario: ")
        + f"{len(selected)} / {len(entries)} "
        + text(
            "type-region entries. Detail starts on page 2. ",
            "entradas de tipo y región. Detalle desde página 2. ",
        )
        + text(
            "Limit: non-default counts exclude default VPC network objects; ",
            "Límite: los recuentos excluyen objetos de red de VPC predeterminada; ",
        )
        + text(
            "uncollected entries are unknown, not zero. ",
            "las entradas no recogidas son desconocidas, no cero. ",
        )
        + (
            text("Coverage gaps: ", "Brechas de cobertura: ")
            + (
                ", ".join(f"{key}@{place}: {status}" for key, place, status in limits)
                if limits
                else text("none recorded.", "ninguna registrada.")
            )
            if item.id != "1.3"
            else ""
        )
    )
    # The complete coverage index can itself span pages; detail starts after it.
    coverage = _pack_item_facts(item, (summary,), heading=heading)
    rows = []
    for key, place, entry, snapshot in selected:
        counts = (
            proposal["global_counts"]
            if place == "global"
            else proposal["non_default_regional_counts"].get(place, {})
        )
        count = counts.get(key)
        value = str(count) if entry.status.value == "collected" and count is not None else "unknown"
        citation = _citation_footer((Origin(snapshot, key, place),))
        rows.append(
            _FactRow(
                f"{place} | {key.removeprefix('inventory/')} | {value} | {entry.status.value}",
                citation,
            )
        )
    details = _pack_item_facts(
        item,
        rows or [_FactRow(text("No matching entries.", "No hay entradas coincidentes."))],
        heading=heading,
    )
    return _render_item_page(
        item, coverage + details, page, project.account_id, heading=heading, language=language
    )


def _item_fact_heading(item: Item) -> str:
    return f"Item {item.id} | Evidence status and facts"


def _pack_item_facts(
    item: Item,
    rows: Iterable[_FactRow],
    *,
    compact: bool = False,
    heading: str | None = None,
    compact_body: Callable[[str, set[str]], str] | None = None,
) -> list[list[_FactRow]]:
    heading = heading or _item_fact_heading(item)
    # Compact rows are measured after sanitizing. Leave room for the wrapper and page label.
    limit = _EVIDENCE_PAGE_LIMIT - 192 - _LONG_READ_RESERVE if compact else _EVIDENCE_PAGE_PAYLOAD
    pages: list[list[_FactRow]] = []
    current: list[_FactRow] = []
    cited = set()
    mentioned: set[str] = set()
    used = len(heading)
    for row in rows:
        if len(heading) + 1 + len(row.body) + len(row.footer) > limit:
            row = _FactRow("Evidence reference exceeds page limit; use the evidence index.")
        body = compact_body(row.body, mentioned) if compact_body else row.body
        footer = row.footer
        if compact:
            tokens = [token for token in footer.splitlines() if token]
            footer = "".join(f"\n{token}" for token in tokens if token not in cited)
        if used + 1 + len(body) + len(footer) > limit:
            pages.append(current)
            current = []
            cited.clear()
            mentioned.clear()
            used = len(heading)
            footer = row.footer
            # A row crossing the boundary introduces its ARNs on the new page.
            if compact_body:
                body = compact_body(row.body, mentioned)
        if compact:
            cited.update(tokens)
        current.append(row._replace(body=body, footer=footer) if (body, footer) != row[:2] else row)
        used += 1 + len(body) + len(footer)
    pages.append(current)
    return pages


def _paginated_item_facts(item: Item, rows: Iterable[_FactRow], page: int, account_id: str) -> str:
    return _render_item_page(item, _pack_item_facts(item, rows), page, account_id)


# The items phase_facts accepts permission filters on, and per filter the items that accept it.
# The report check reads these same sets, so a request is refused exactly when phase_facts would.
FILTER_ITEMS = frozenset(PRIMARY_ROWS)
FILTER_ITEMS_BY_NAME: dict[str, frozenset[str]] = {
    "identity": FILTER_ITEMS,
    "identity_kind": FILTER_ITEMS,
    "policy": FILTER_ITEMS,
    "family": frozenset(FAMILIES),
    "administrative_only": frozenset({"5.1"}),
}

# Only set during a report's first page read. The context is propagated to sync MCP tools
# by the in-memory transport, and reset after the call; conversational reads never cache.
_REPORT_PAGE_CAPTURE: ContextVar[dict | None] = ContextVar("report_page_capture", default=None)
_COMPUTE_SCOPE_ROW: ContextVar[_FactRow | None] = ContextVar("compute_scope_row", default=None)


def _capture_fact(name: str, fact: object) -> None:
    """Report reads keep the structured fact that an item page row was built from.

    Only a report's first page read has a capture; conversational reads store nothing.
    """
    capture = _REPORT_PAGE_CAPTURE.get()
    if capture is not None:
        capture.setdefault("facts", {})[name] = fact


def _compute_inventory_scope_row(directory, project):
    keys = (
        "inventory/ec2_instances",
        "inventory/lambda_functions",
        "inventory/ecr_repositories",
        "inventory/ecs_clusters",
        "inventory/eks_clusters",
    )
    regions, sources = current_account_inventory_sources(
        directory,
        account_id=project.account_id,
        partition=project.partition,
        global_keys=(),
        regional_keys=keys,
    )
    confirmed = set(
        current_full_capture_regions(
            directory, account_id=project.account_id, partition=project.partition
        )
    )
    outside = [r for r in regions if r not in confirmed]
    if not outside:
        return None
    totals = Counter()
    missing = 0
    origins = []
    for region in outside:
        for key in keys:
            row = sources[key, region]
            data = row.entry.data if row.entry is not None else None
            if row.status != "collected" or not isinstance(data, Mapping):
                missing += 1
                continue
            count = data.get("count")
            if not isinstance(count, int) or count < 0:
                missing += 1
                continue
            totals[key] += count
            if row.snapshot:
                origins.append(Origin(row.snapshot, key, region))
    language = resolve_project_language(project.language)
    body = engine_text(
        "compute.outside_inventory",
        language,
        regions=len(outside),
        missing=missing,
        instances=totals[keys[0]],
        functions=totals[keys[1]],
        repositories=totals[keys[2]],
        ecs=totals[keys[3]],
        eks=totals[keys[4]],
    )
    # The full set is queryable through the evidence index; keep page one bounded.
    cited = origins[:10]
    return _FactRow(body, _citation_footer(cited))


def render_report_cached_page(captured: dict, page: int) -> str:
    """Render a later page from one report's already computed item facts."""
    return _render_item_page(
        captured["item"],
        captured["pages"],
        page,
        captured["account_id"],
        heading=captured["heading"],
        language=captured["language"],
    )


def _render_item_page(
    item: Item,
    pages: list[list[_FactRow]],
    page: int,
    account_id: str,
    *,
    heading: str | None = None,
    language: ProjectLanguage = "en",
) -> str:
    capture = _REPORT_PAGE_CAPTURE.get()
    if capture is not None:
        capture.update(
            item=item, pages=pages, account_id=account_id, heading=heading, language=language
        )
    total = len(pages)
    if not 1 <= page <= total:
        return _wrapped(_FACT_SOURCE, engine_text("segmentation.page_range", language, total=total))
    selected = pages[page - 1]
    scope_row = _COMPUTE_SCOPE_ROW.get() if item.id.startswith("6.") and page == 1 else None
    if scope_row is not None:
        selected = [*selected[:1], scope_row, *selected[1:]]
    emitted = frozenset(token for row in selected for token in row.emitted)
    content = _wrapped(
        _FACT_SOURCE,
        "\n".join([heading or _item_fact_heading(item), *(row.body for row in selected)]),
        account_id=account_id,
        emitted=emitted,
    )
    footer = "".join(row.footer for row in selected)
    label = engine_text("segmentation.page", language, page=page, total=total)
    result = f"{label}\n{content}{footer}"
    if len(result) > _EVIDENCE_PAGE_LIMIT:
        return _wrapped(_FACT_SOURCE, "Phase facts page exceeded the output limit.")
    return result


def _segmentation_line(row: dict, language: ProjectLanguage) -> str:
    def label(value):
        return engine_text(f"segmentation.value.{value}", language)

    values = dict(row["values"])
    template = row["kind"]
    if template == "endpoint_vpc":
        template = "endpoint_vpc_observed"
    elif template == "endpoint_service_in_use":
        template = (
            "endpoint_service_always_available"
            if values.pop("always_available", False)
            else "endpoint_service_evidenced"
        )
    elif template == "vpc_environment" and values["environment"] == "unclassified":
        template = "vpc_environment_unclassified"
    if values.pop("many_vpcs", False):
        values["local"] = label("see_vpc_rows")
    if row["kind"] in (
        "nacl_deny_shadowed",
        "default_vpc_with_resources",
        "main_route_table_internet_egress",
        "deleted_route_target",
        "unrestricted_security_group_egress",
        "default_security_group_in_use_or_with_rules",
        "endpoint_full_access_policy",
    ):
        line = segmentation_finding_line(row, language)
    else:
        if row["kind"] == "connection_gap":
            for key in ("listing", "state"):
                values[key] = engine_text(f"segmentation.connections.{values[key]}", language)
        for field in (
            "tier",
            "association",
            "classification",
            "direction",
            "role",
            "side",
            "environment",
            "method",
            "policy",
        ):
            if field in values:
                values[field] = label(values[field] or "unknown")
        if "tiers" in values:
            values["tiers"] = ", ".join(map(label, values["tiers"]))
        for field, value in values.items():
            if field == "default" and row["kind"] == "acl" and value is not None:
                values[field] = label("default" if value else "custom")
            elif type(value) is bool:
                values[field] = label("yes" if value else "no")
            elif (field, value) in (("protocol", "all_traffic"), ("ports", "all_ports")):
                values[field] = label(value)
            elif value is None or value == "":
                values[field] = label("none" if field in ("description", "ports") else "unknown")
        hint = row["values"].get("hint")
        values["hints"] = engine_text("segmentation.hints", language, hints=hint) if hint else ""
        line = engine_text(
            f"segmentation.row.{template}",
            language,
            vpc=row["vpc"] or label("unknown"),
            **values,
        )
    return f"{row['region']}: {line}"


def _sensitive_lines(row, language):
    kind = row["kind"].removeprefix("sensitive_")
    values = dict(row["values"])

    def path_label(key):
        return engine_text(f"network_path.{key}", language)

    if kind == "candidate":
        values["category"] = engine_text(
            f"segmentation.sensitive.type.{values['category']}", language
        )
    if kind == "group":
        values["verdict"] = path_label(values["verdict"])
        values["attribution"] = ", ".join(map(path_label, values["attribution"]))
    if kind == "block":
        values["layer"] = path_label(values["layer"])
        values["rule"] = path_label(values["rule"])
        rule_details = (
            *values["objects"],
            path_label(values["direction"]) if values["direction"] else "",
        )
        if details := ", ".join(filter(None, rule_details)):
            values["rule"] += f" ({details})"
    if kind == "unknown":
        values["limits"] = "; ".join(map(path_label, values["limits"]))
    if kind == "unavailable":
        values["reason"] = path_label(values["reason"])
    unknown = engine_text("segmentation.value.unknown", language)
    for key in ("requester", "interface_type", "interface"):
        if key in values and not values[key]:
            values[key] = unknown
    yield engine_text(
        f"segmentation.sensitive.{kind}",
        language,
        region=row["region"] or unknown,
        vpc=row["vpc"] or unknown,
        **values,
    )
    # Render one bounded set of port intervals at a time so paging never drops ports.
    for allowed in values.get("allowed", ()):
        ranges = [str(lo) if lo == hi else f"{lo}–{hi}" for lo, hi in allowed["ports"]]
        for start in range(0, max(1, len(ranges)), 16):
            yield engine_text(
                "segmentation.sensitive.allowed",
                language,
                source=values["source"],
                destination=values["destination"],
                protocol=allowed["protocol"],
                ports=", ".join(ranges[start : start + 16])
                or engine_text("segmentation.sensitive.portless", language),
            )


def _segmentation_pages(
    directory, phase, item, view, page, project, *, region=None, vpc=None, resources=None
):
    language = resolve_project_language(project.language)

    def text(key, **values):
        return engine_text(f"segmentation.{key}", language, **values)

    selected = (item.id,) if item else tuple(SEGMENTATION_ITEMS)
    heading = text("heading", item=item.id) if item else get_phase_title(phase.id, language)
    if item is not None and item.id not in SEGMENTATION_ITEMS:
        body = text("process" if item.id == "3.12" else "no_fact")
        return _render_item_page(
            item, [[_FactRow(body)]], page, project.account_id, heading=heading, language=language
        )
    if view is None:
        return _wrapped(_FACT_SOURCE, text("no_snapshot"))
    anchor = item or phase.items[0]
    keys = {key for id_ in selected for key in SEGMENTATION_SOURCES[SEGMENTATION_ITEMS[id_]]}
    scope = set(project.regions) if region is None else set(project.regions) & {region}
    if GROUP_INVENTORY in keys:
        inventory = current_linked_inventory(
            directory, GROUP_INVENTORY, account_id=project.account_id, partition=project.partition
        )
        view = with_security_group_inventory(view, inventory)
    sensitive = "3.5" in selected
    if sensitive and not resources:
        # Prefer the exact linked inventory; a later inventory must not be joined to old ENIs.
        view = {ref: source for ref, source in view.items() if ref[0] not in SENSITIVE_INVENTORY}
        for key in SENSITIVE_INVENTORY:
            inventory = current_linked_inventory(
                directory, key, account_id=project.account_id, partition=project.partition
            )
            if inventory.snapshot:
                view.update(
                    ((key, source.region), (source.entry, inventory.snapshot))
                    for source in inventory.regions
                    if source.entry is not None
                )
    if "3.9" in selected:
        view = {ref: source for ref, source in view.items() if ref[0] not in ENDPOINT_INVENTORY}
        for key in ENDPOINT_INVENTORY:
            inventory = current_linked_inventory(
                directory, key, account_id=project.account_id, partition=project.partition
            )
            if not inventory.snapshot:
                break
            if key == BUCKETS:
                # Bucket inventory is account-wide and is not included in the regional join.
                citation = SnapshotCitation(snapshot=inventory.snapshot, key=key, region="global")
                if entry := read_snapshot_entry(directory, citation):
                    view[key, "global"] = entry, inventory.snapshot
            else:
                view.update(
                    ((key, source.region), (source.entry, inventory.snapshot))
                    for source in inventory.regions
                    if source.entry is not None
                )
    evidence_scope = set(project.regions) if sensitive or {"3.8", "3.10"} & set(selected) else scope
    if {"3.8", "3.9"} & set(selected) or sensitive:
        evidence_scope = evidence_scope | {"global"}
    view, _ = _verified_fact_view(
        directory,
        SnapshotView({ref: value for ref, value in view.items() if ref[1] in evidence_scope}),
        keys,
    )

    def footer(row):
        return _citation_footer(
            Origin(view[ref][1], *ref) for ref in row["evidence_keys"] if ref in view
        )

    summaries, coverage, details, candidates = [], [], [], []
    for id_ in selected:
        fact = run_fact(
            SEGMENTATION_ITEMS[id_],
            phase,
            view,
            regions=project.regions,
            region_filter=region,
            vpc_filter=vpc,
            account_id=project.account_id,
            resources=resources,
        )
        summaries.append(
            _FactRow(text("summary", title=get_item_title(id_, language), regions=len(scope)))
        )
        empty_filters = set()
        if id_ == "3.9":
            sources, reason = current_full_regional_sources(
                directory,
                "cloudwatch/metric_filters",
                account_id=project.account_id,
                partition=project.partition,
            )
            if not reason:
                for saved in sources:
                    if (
                        saved.region in scope
                        and saved.status == "collected"
                        and saved.entry is not None
                        and not saved.entry.data
                    ):
                        empty_filters.add(saved.region)
                        summaries.append(
                            _FactRow(
                                text("filters_empty", region=saved.region),
                                _citation_footer(
                                    (
                                        Origin(
                                            saved.snapshot,
                                            "cloudwatch/metric_filters",
                                            saved.region,
                                        ),
                                    )
                                ),
                            )
                        )
        for row in fact["coverage"]:
            unknown = row["values"]["unknown"]
            if id_ == "3.9" and row["region"] in empty_filters:
                unknown = tuple(key for key in unknown if key != "cloudwatch/metric_filters")
                if not unknown:
                    continue
            missing = ", ".join(unknown) or text("value.none")
            coverage.append(
                _FactRow(
                    text(
                        "coverage.3.9" if id_ == "3.9" else "coverage",
                        region=row["region"],
                        unknown=missing,
                    ),
                    footer(row),
                )
            )
        if id_ == "3.5":
            counts = fact["counts"]
            if resources:
                summaries.append(
                    _FactRow(
                        text(
                            "sensitive.calculated",
                            targets=counts.get("sensitive_target", 0),
                            groups=counts.get("sensitive_group", 0),
                            unknown=counts.get("sensitive_unknown", 0),
                        )
                    )
                )
                summaries.append(_FactRow(engine_text("network_path.basis", language)))
            else:
                summaries.append(
                    _FactRow(
                        text("sensitive.proposals", count=counts.get("sensitive_candidate", 0))
                    )
                )
            for row in fact["rows"] if item is not None else ():
                dest = candidates if row["kind"] == "sensitive_candidate" else details
                for line in _sensitive_lines(row, language):
                    dest.append(
                        _FactRow(
                            _bounded(_safe_text(line, account_id=project.account_id), 1024),
                            footer(row),
                        )
                    )
            continue
        counts = dict.fromkeys(
            (
                "vpc",
                "subnet",
                "default_vpc_with_resources",
                "acl",
                "acl_association",
                "nacl_deny_shadowed",
                "broad_ingress",
                "prefix_not_evaluated",
                "egress_unrestricted",
                "egress_broad",
                "egress_restricted",
                "egress_unknown",
                "default_security_group_in_use_or_with_rules",
                "unattached_security_group",
                "security_group_rule_without_description",
                "security_group_cross_tier",
                "subnet_table",
                "main_table",
                "main_route_table_internet_egress",
                "deleted_route_target",
                "blackhole",
                "peer",
                "transit_gateway",
                "transit_attachment",
                "transit_table",
                "tgw_route",
                "vpn",
                "dx_connection",
                "dx_interface",
                "dx_gateway",
                "private_link",
                "connection_gap",
                "endpoint_vpc",
                "private_endpoint",
                "endpoint_service_in_use",
                "endpoint_service_missing",
                "endpoint_full_access_policy",
                "vpc_environment",
                "environment_connection",
                "vpc_inspection",
            ),
            0,
        )
        summaries.append(_FactRow(text(f"counts.{id_}", **(counts | fact["counts"]))))
        if id_ == "3.8":
            summaries.append(_FactRow(text("connections.limits")))
        if id_ == "3.9":
            summaries.append(_FactRow(text("limits.3.9.service_usage")))
        if id_ in {"3.10", "3.11"}:
            summaries.append(_FactRow(text(f"limits.{id_}")))
        if fact["not_applicable"]:
            summaries.append(_FactRow(text("not_applicable")))
        if item is not None:
            for row in fact["rows"]:
                line = _bounded(
                    _safe_text(_segmentation_line(row, language), account_id=project.account_id),
                    1024,
                )
                details.append(_FactRow(line, footer(row)))
    prefix = _pack_item_facts(
        anchor, chain(summaries, candidates, coverage), heading=heading, compact=True
    )
    if details:
        prefix[0].insert(len(summaries), _FactRow(text("details", page=len(prefix) + 1)))
        prefix += _pack_item_facts(anchor, details, heading=heading, compact=True)
    elif item is not None and not candidates:
        prefix[0].insert(len(summaries), _FactRow(text("no_matches")))
    return _render_item_page(
        anchor, prefix, page, project.account_id, heading=heading, language=language
    )


_EXPOSURE_BALANCER_ARN = re.compile(
    r"\b(?P<arn>arn:aws(?:-[\w-]+)?:elasticloadbalancing:[\w-]+:\d{12}:"
    r"(?:loadbalancer/(?:(?:app|net|gwy)/)?(?P<balancer>[\w-]+)(?:/[0-9a-f]+)?"
    r"|listener/(?:app|net|gwy)/(?P<parent>[\w-]+)/[0-9a-f]+/(?P<listener>[0-9a-f]+)))"
    r"(?![\w/-])(?: \((?P<binding>[A-Z_]+/\d+)\))?"
)


def _exposure_arn_compactor(view):
    bindings = {}
    for key, region in view:
        if key != ELBV2_KEY:
            continue
        for balancer in balancer_listings(view, region, key) or ():
            if balancer.get("ListenersStatus") != "collected":
                continue
            for listener in records(balancer.get("Listeners")) or ():
                arn = listener.get("ListenerArn")
                binding = f"{listener.get('Protocol')}/{listener.get('Port')}"
                if isinstance(arn, str) and re.fullmatch(r"[A-Z_]+/\d{1,5}", binding):
                    bindings[arn] = binding

    def compact(body, mentioned):
        def display(match):
            arn = match["arn"]
            if arn not in mentioned:
                mentioned.add(arn)
                return match[0]
            if match["parent"]:
                binding = match["binding"] or bindings.get(arn) or match["listener"]
                return f"{match['parent']} {binding}"
            return match["balancer"] + match[0][len(arn) :]

        return _EXPOSURE_BALANCER_ARN.sub(display, body)

    return compact


def _exposure_pages(directory, phase, item, view, page, project, *, region=None):
    language = resolve_project_language(project.language)

    def t(key, **values):
        return engine_text(f"exposure.{key}", language, **values)

    def label(value):
        return engine_text(f"segmentation.value.{value}", language)

    def net(key):
        return engine_text(f"network_path.{key}", language)

    def decision_rule(rule):
        identifier = str(rule["rule"])
        try:
            identifier = net(identifier)
        except KeyError:
            pass  # An actual rule number or ID is not a translation key.
        entities = [str(rule[key]) for key in ("table", "target", "acl", "group") if rule.get(key)]
        return f"{identifier} ({', '.join(entities)})" if entities else identifier

    def shown(values):
        return ", ".join(map(str, values)) or label("none")

    def ranges(values):
        return ", ".join(str(lo) if lo == hi else f"{lo}–{hi}" for lo, hi in values)

    def protocols(allowed):
        return shown(f"{proto} {ranges(ports)}" if ports else proto for proto, ports in allowed)

    anchor = item or phase.items[0]
    heading = (
        engine_text("segmentation.heading", language, item=item.id)
        if item
        else get_phase_title(phase.id, language)
    )
    if item is not None and item.id not in EXPOSURE_ITEMS:
        body = engine_text("segmentation.no_fact", language)
        return _render_item_page(
            anchor, [[_FactRow(body)]], page, project.account_id, heading=heading, language=language
        )
    if view is None:
        return _wrapped(_FACT_SOURCE, engine_text("segmentation.no_snapshot", language))
    selected = (item.id,) if item else tuple(EXPOSURE_ITEMS)
    keys = {key for id_ in selected for key in EXPOSURE_SOURCES[EXPOSURE_ITEMS[id_]]}
    scope = set(project.regions) if region is None else set(project.regions) & {region}
    view, _ = _verified_fact_view(
        directory,
        SnapshotView(
            {
                ref: value
                for ref, value in view.items()
                if ref[1] in scope
                or (
                    ref[1] == "global"
                    and ref[0]
                    in (
                        *GLOBAL_STORAGE_KEYS,
                        *GLOBAL_EDGE_KEYS,
                        *GLOBAL_CERTIFICATE_KEYS,
                        *GLOBAL_DNS_KEYS,
                    )
                )
                or (
                    (
                        region == "global"
                        and (selected == ("2.10",) or "2.14" in selected)
                        or selected == ("2.12",)
                    )
                    and ref[1] in project.regions
                )
            }
        ),
        keys,
    )

    def cited(body, refs=()):
        return _FactRow(
            _bounded(_safe_text(body, account_id=project.account_id), 1024),
            _citation_footer(Origin(view[ref][1], *ref) for ref in refs if ref in view),
        )

    summaries, overview, details, coverage = [], [], [], []
    for id_ in selected:
        fact = run_fact(
            EXPOSURE_ITEMS[id_], phase, view, regions=project.regions, region_filter=region
        )
        summaries.append(
            cited(
                engine_text(
                    "segmentation.summary",
                    language,
                    title=get_item_title(id_, language),
                    regions=len(fact["regions"]) if id_ in ("2.12", "2.14") else len(scope),
                )
            )
        )
        counts = fact["counts"]
        if id_ == "2.2":
            summaries.append(
                cited(
                    t(
                        "counts.2.2",
                        open_group=counts.get("open_group", 0),
                        none=counts.get("none", 0),
                    )
                )
            )
        elif id_ == "2.3":
            summaries.append(
                cited(
                    t(
                        "counts.2.3",
                        public_subnet=counts.get("public_subnet", 0),
                        internet_acl_shadow=counts.get("internet_acl_shadow", 0),
                    )
                )
            )
            summaries.append(cited(t("nacl_basis")))
        elif id_ == "2.6":
            summaries.append(
                cited(
                    t(
                        "storage.counts",
                        **{
                            key: counts.get(key, 0)
                            for key in (
                                "public",
                                "shared_accounts",
                                "unknown",
                                "websites",
                                "access_points",
                            )
                        },
                    )
                )
            )
            if item is not None:
                summaries.append(cited(t("storage.scope")))
        elif id_ == "2.7":
            if fact["coverage"]:
                summaries.append(
                    cited(
                        t("api.undetermined"),
                        tuple(ref for row in fact["coverage"] for ref in row["evidence_keys"]),
                    )
                )
            summaries.append(
                cited(
                    t(
                        "api.counts",
                        **{
                            key: (
                                t("count.undetermined")
                                if key == "unauthenticated" and fact["coverage"]
                                else counts.get(key, 0)
                            )
                            for key in (
                                "unauthenticated",
                                "restricted",
                                "unknown",
                                "private",
                                "disabled",
                                "settings_only",
                                "cors_preflight",
                            )
                        },
                    )
                )
            )
            summaries.append(cited(t("api.scope")))
        elif id_ == "2.8":
            summaries.append(
                cited(
                    t(
                        "managed.counts",
                        **{
                            key: counts.get(key, 0)
                            for key in ("effective", "apparent", "world_open", "public_endpoint")
                        },
                    )
                )
            )
            if item is not None:
                summaries.append(cited(net("basis")))
                summaries.append(cited(t("managed.eks_scope")))
            if proposed := proposed_managed_applicability(fact, language):
                summaries.append(cited(*proposed))
        elif id_ == "2.9":
            if fact["limitations"]:
                summaries.append(
                    cited(
                        t("policy.undetermined"),
                        tuple(ref for row in fact["limitations"] for ref in row["evidence_keys"]),
                    )
                )
            else:
                summaries.append(cited(t("policy.counts", **counts)))
            for row in fact["limitations"]:
                overview.append(
                    cited(t(f"policy.{row['kind']}", region=row["region"]), row["evidence_keys"])
                )
        elif id_ == "2.10":
            uncertain_origins = [
                row
                for row in fact["rows"]
                if any(origin["bypass"] == "unknown" for origin in row["values"].get("origins", ()))
            ]
            if uncertain_origins or fact["coverage"]:
                summaries.append(
                    cited(
                        t("edge.undetermined"),
                        tuple(
                            ref
                            for row in (*uncertain_origins, *fact["coverage"])
                            for ref in row["evidence_keys"]
                        ),
                    )
                )
            summaries.append(
                cited(
                    t(
                        "edge.counts",
                        **{
                            key: (
                                t("count.undetermined")
                                if key == "bypassable" and (uncertain_origins or fact["coverage"])
                                else counts.get(key, 0)
                            )
                            for key in (
                                "cloudfront_edge",
                                "alb_edge",
                                "api_stage_edge",
                                "associated",
                                "absent",
                                "bypassable",
                            )
                        },
                    )
                )
            )
            if refs := fact["no_edge_controls"]:
                summaries.append(cited(t("edge.no_controls"), refs))
            if item is not None:
                summaries.append(cited(t("edge.scope")))
        elif id_ == "2.11":
            summaries.append(
                cited(
                    t(
                        "edge.tls_counts",
                        **{
                            key: counts.get(key, 0)
                            for key in (
                                "listener_tls",
                                "cloudfront_tls",
                                "api_domain_tls",
                                "obsolete",
                                "unknown",
                            )
                        },
                    )
                )
            )
            summaries.append(cited(t("edge.tls_scope")))
        elif id_ == "2.12":
            summaries.append(
                cited(
                    t(
                        "acm.counts",
                        **{
                            key: counts.get(key, 0)
                            for key in (
                                "total",
                                "expired",
                                "expiring",
                                "unknown",
                                "orphaned",
                                "weak_rsa",
                            )
                        },
                    )
                )
            )
            if item is not None:
                summaries.append(cited(t("acm.scope")))
            if proposed := proposed_certificate_applicability(fact, language):
                summaries.append(cited(*proposed))
        elif id_ == "2.13":
            summaries.append(
                cited(
                    t(
                        "egress.counts",
                        **{
                            key: counts.get(key, 0)
                            for key in ("resources", "reachable", "unreachable", "unknown")
                        },
                    )
                )
            )
            if item is not None:
                summaries.extend((cited(net("basis")), cited(t("egress.scope"))))
        elif id_ == "2.14":
            summaries.append(
                cited(
                    t(
                        "dns.counts",
                        **{
                            key: counts.get(key, 0)
                            for key in (
                                "zones",
                                "candidate",
                                "delegation_review",
                                "not_verifiable",
                                "not_visible",
                                "matched",
                            )
                        },
                    ),
                    (("route53/hosted_zones", "global"),) if fact["regions"] else (),
                )
            )
            if item is not None:
                summaries.append(cited(t("dns.scope")))
        else:
            count = sum(
                bool(row["values"]["admin_ports"] or row["values"]["data_ports"])
                for row in fact["rows"]
            )
            summaries.append(
                cited(
                    t(
                        "counts",
                        effective=counts.get("effective", 0),
                        priority=count,
                        apparent=counts.get("apparent", 0),
                    )
                )
            )
            if item is not None:
                summaries.append(cited(net("basis")))
            if id_ in ("2.1", "2.4"):
                summaries.append(cited(t("balancer_scope")))
            if id_ == "2.1" and counts.get("api_entry_point"):
                summaries.append(cited(t("api.entry_counts", count=counts["api_entry_point"])))
            if id_ == "2.1" and counts.get("cloudfront_entry_point"):
                summaries.append(
                    cited(
                        t("edge.entry_count", count=counts["cloudfront_entry_point"]),
                        (("cloudfront/distributions", "global"),),
                    )
                )
        if id_ == "2.5":
            summaries.append(
                cited(
                    t("watched", admin=shown(fact["admin_ports"]), data=shown(fact["data_ports"]))
                )
            )
            if proposed := proposed_port_applicability(fact, language):
                summaries.append(cited(*proposed))
        if item is not None and not fact["rows"]:
            summaries.append(cited(engine_text("segmentation.no_matches", language)))
        for row in fact["coverage"]:
            coverage.append(
                cited(
                    t("missing", region=row["region"], keys=shown(row["values"]["unknown"])),
                    row["evidence_keys"],
                )
            )
        for row in fact["rows"] if item is not None else ():
            kind = row["kind"]
            refs = row["evidence_keys"]
            values = dict(row["values"], region=row["region"], vpc=row["vpc"])
            if id_ == "2.13":
                groups = values["groups"]
                endpoints = values["endpoints"]
                details.append(
                    cited(
                        t(
                            "egress.interface",
                            **dict(
                                values,
                                verdict=net(values["verdict"]).capitalize(),
                                allowed=protocols(values["allowed"]),
                                tier=label(values["tier"]),
                                table=values["table"] or label("unknown"),
                                association=label(values["association"] or "unknown"),
                                groups=label("unknown")
                                if groups is None
                                else shown(f"{group}: {label(status)}" for group, status in groups),
                                endpoints=label("unknown") if endpoints is None else len(endpoints),
                            ),
                        ),
                        refs,
                    )
                )
                for path in values["paths"]:
                    details.append(
                        cited(
                            t(
                                "egress.gateway",
                                interface=values["interface"],
                                peer=path["peer"],
                                way=net(path["way"]),
                                target=path["target"],
                                allowed=protocols(path["allowed"]),
                            ),
                            refs,
                        )
                    )
                for endpoint in endpoints or ():
                    details.append(
                        cited(
                            t("egress.endpoint", vpc=row["vpc"], **endpoint),
                            (("ec2/vpc_endpoints", row["region"]),),
                        )
                    )
                continue
            if id_ == "2.14":
                details.append(
                    cited(
                        t(
                            "dns.record",
                            **dict(
                                values,
                                zone_type=t("dns.private" if values["private"] else "dns.public"),
                                targets=shown(values["targets"]),
                                alias_zone=values["alias_zone"] or label("none"),
                                status=t(f"dns.status.{values['status']}"),
                                target_type=t(f"dns.target.{values['target_type']}"),
                            ),
                        ),
                        refs,
                    )
                )
                continue
            if id_ == "2.6":

                def block_flags(settings):
                    if settings is None:
                        return label("unknown")
                    return shown(
                        t("storage.preventive_flag", flag=flag)
                        if flag in ("BlockPublicPolicy", "BlockPublicAcls")
                        else flag
                        for flag, enabled in settings.items()
                        if enabled
                    )

                resource = values["resource"]
                location = row["region"] if row["region"] != "global" else label("unknown")
                overview.append(
                    cited(
                        t(
                            "storage.entity",
                            resource=resource,
                            region=location,
                            kind=t(f"storage.{kind}"),
                            status=t(f"storage.{values['status']}"),
                        ),
                        refs,
                    )
                )
                if kind == "s3_bucket":
                    overview.append(
                        cited(
                            t(
                                "storage.bucket_settings",
                                resource=resource,
                                policy=t(f"storage.grant.{values['policy']}"),
                                acl=t(f"storage.grant.{values['acl']}"),
                                account=block_flags(values["account_block"]),
                                bucket=block_flags(values["public_access_block"]),
                                website=t(f"storage.website.{values['website']}"),
                            ),
                            refs,
                        )
                    )
                elif kind == "access_point":
                    overview.append(
                        cited(
                            t(
                                "storage.point_settings",
                                resource=resource,
                                bucket=values["bucket"] or label("unknown"),
                                origin=t(f"storage.origin.{values['network_origin']}"),
                                block=block_flags(values["public_access_block"]),
                            ),
                            refs,
                        )
                    )
                accounts = values.get("accounts") or ()
                for start in range(0, len(accounts), 8):
                    overview.append(
                        cited(
                            t(
                                "storage.shares",
                                resource=resource,
                                region=location,
                                accounts=shown(accounts[start : start + 8]),
                            ),
                            refs,
                        )
                    )
                continue
            if kind == "managed_database":
                overview.append(
                    cited(
                        t(
                            "managed.database",
                            **dict(
                                values,
                                status=t(values["status"]),
                                reason=t(f"managed.reason.{values['reason']}"),
                                engine=values["engine"] or label("unknown"),
                                port=values["port"] if values["port"] else label("unknown"),
                                interfaces=shown(values["interfaces"]),
                            ),
                        ),
                        refs,
                    )
                )
                for match in values["interface_attributions"]:
                    overview.extend(
                        cited(line, refs)
                        for line in managed_attribution_lines(
                            language, values["resource"], values["vpc"], match
                        )
                    )
                for interface, verdict, paths, limits in values["paths"]:
                    explanations = {
                        decision_rule(rule)
                        for path in paths
                        for decision in path["decisions"]
                        if decision["decision"] in ("block", "unknown", "partial")
                        for rule in decision["rules"]
                        if rule["action"] != "allow"
                    }
                    overview.append(
                        cited(
                            t(
                                "managed.database_path",
                                resource=values["resource"],
                                interface=interface,
                                verdict=net(verdict),
                                reasons=shown(sorted(explanations) or map(net, limits)),
                            ),
                            refs,
                        )
                    )
                continue
            if kind == "eks_endpoint":
                private = values["private"]
                overview.append(
                    cited(
                        t(
                            "managed.eks",
                            **dict(
                                values,
                                status=t(f"managed.{values['status']}"),
                                private=t("managed.enabled" if private else "managed.disabled")
                                if type(private) is bool
                                else label("unknown"),
                                vpc=values["vpc"] or label("unknown"),
                            ),
                        ),
                        refs,
                    )
                )
                cidrs = values["cidrs"] or ()
                for offset in range(0, len(cidrs) or 1, 8):
                    overview.append(
                        cited(
                            t(
                                "managed.cidrs",
                                resource=values["resource"],
                                cidrs=label("unknown")
                                if values["cidrs"] is None
                                else shown(cidrs[offset : offset + 8]),
                            ),
                            refs,
                        )
                    )
                continue
            if kind == "external_finding":
                overview.append(
                    cited(
                        t(
                            "policy.finding",
                            **dict(
                                values,
                                status=t(f"policy.status.{values['status']}"),
                                resource_type=values["resource_type"] or label("unknown"),
                            ),
                        ),
                        refs,
                    )
                )
                for field in ("principals", "actions"):
                    parts = values[field]
                    for offset in range(0, len(parts), 8):
                        overview.append(
                            cited(
                                t(
                                    f"policy.{field}",
                                    finding=values["finding"],
                                    entries=shown(parts[offset : offset + 8]),
                                ),
                                refs,
                            )
                        )
                continue
            if kind in ("api_entry_point", "api_auth"):
                surface = t(f"api.surface.{values['surface']}")
                resource = values["resource"]
                if name := values.get("name"):
                    resource = f"{name} ({resource})"
                status = t(f"api.status.{values['status']}")
                if kind == "api_entry_point":
                    body = t(
                        "api.entry",
                        resource=resource,
                        surface=surface,
                        status=status,
                        region=row["region"],
                        exposure=t("apparent")
                        if values["exposure"] == "apparent"
                        else t("api.no_public_endpoint"),
                    )
                elif values["surface"] == "appsync":
                    body = t(
                        "api.appsync_auth",
                        resource=resource,
                        region=row["region"],
                        auth=shown(values["auth"]),
                    )
                else:
                    target = (
                        values.get("target") or values.get("integration_type") or label("unknown")
                    )
                    if values.get("integration_type") and values["integration_type"] != target:
                        target = f"{values['integration_type']} ({target})"
                    if url := values.get("url"):
                        resource = f"{resource} ({url})"
                    if (
                        values.get("policy") in ("unknown", "restricted")
                        and values["policy"] != values["status"]
                    ):
                        status += f"; {t('api.status.' + values['policy'])}"
                    body = t(
                        "api.route",
                        resource=resource,
                        surface=surface,
                        region=row["region"],
                        status=status,
                        target=target,
                    )
                overview.append(cited(body, refs))
                continue
            if kind == "resource":
                addresses = sorted({ip for eni in values["interfaces"] for ip in eni["addresses"]})
                preview = shown([*addresses[:3], "…"] if len(addresses) > 3 else addresses)
                overview.append(
                    cited(
                        t(
                            "resource",
                            **dict(
                                values,
                                resource_kind=t(f"kind.{values['resource_kind']}"),
                                exposure=t(values["exposure"]),
                                addresses=preview,
                                allowed=protocols(values["allowed"].items()),
                                admin=shown(values["admin_ports"]),
                                data=shown(values["data_ports"]),
                            ),
                        ),
                        refs,
                    )
                )
                for interface in values["interfaces"]:
                    verdict = interface["verdict"]
                    details.append(
                        cited(
                            t(
                                "interface",
                                resource=values["resource"],
                                region=row["region"],
                                interface=interface["interface"] or label("unknown"),
                                subnet=interface["subnet"] or label("unknown"),
                                verdict=t(verdict) if verdict == "not_evaluated" else net(verdict),
                                addresses=shown(interface["addresses"]),
                                elastic_ips=shown(interface["elastic_ips"]),
                                allowed=protocols(
                                    (rule["protocol"], rule["ports"])
                                    for rule in interface["allowed"]
                                ),
                            ),
                            interface["refs"],
                        )
                    )
                    for decision in interface["decisions"]:
                        rule_ids = sorted({decision_rule(rule) for rule in decision["rules"]})
                        details.append(
                            cited(
                                t(
                                    "decision",
                                    interface=interface["interface"],
                                    layer=net(decision["layer"]),
                                    decision=net(decision["decision"]),
                                    rules=shown(rule_ids),
                                ),
                                ((ref["key"], ref["region"]) for ref in decision["evidence_refs"]),
                            )
                        )
                continue
            if kind == "load_balancer":
                public = {True: "lb_public", False: "lb_internal", None: "lb_scheme_unknown"}
                overview.append(
                    cited(
                        t(
                            kind,
                            **dict(
                                values,
                                public=t(public[values["public"]]),
                                exposure=t(
                                    "lb_none"
                                    if values["exposure"] == "none"
                                    else values["exposure"]
                                ),
                                dns=values["dns"] or label("unknown"),
                                allowed=protocols(values["allowed"].items()),
                                balancer_type=values["balancer_type"] or label("unknown"),
                            ),
                        ),
                        refs,
                    )
                )
                if not values["listeners_known"]:
                    overview.append(cited(t("tls_gap", **values), refs))
                for listener in values["listeners"]:
                    listener_label = t(
                        "listener_label",
                        listener=listener["id"],
                        protocol=listener["protocol"] or label("unknown"),
                        port=listener["port"] or label("unknown"),
                    )
                    first_leg = t("front_leg", listener=listener_label)
                    overview.append(
                        cited(
                            t("leg_verdict", leg=first_leg, verdict=net(listener["verdict"])),
                            listener["refs"],
                        )
                    )
                    if listener["outcome"]:
                        overview.append(
                            cited(t(listener["outcome"], listener=listener_label), refs)
                        )
                    if listener.get("target_gap"):
                        overview.append(cited(t("target_gap", listener=listener_label), refs))
                    legs = [(first_leg, listener["paths"])]
                    for target in listener["targets"]:
                        second_leg = t(
                            "target_leg",
                            listener=listener_label,
                            target=target["id"],
                            protocol=target["protocol"] or label("unknown"),
                            port=target["port"] or label("unknown"),
                        )
                        overview.append(
                            cited(
                                t("leg_verdict", leg=second_leg, verdict=net(target["verdict"])),
                                target["refs"],
                            )
                        )
                        if target["effective"]:
                            overview.append(cited(t("effective_target", leg=second_leg), refs))
                        legs.append((second_leg, target["paths"]))
                    if id_ == "2.4":
                        for leg, paths in legs:
                            for path in paths:
                                for decision in path["decisions"]:
                                    details.append(
                                        cited(
                                            t(
                                                "lb_decision",
                                                leg=leg,
                                                source=path["source"],
                                                destination=path["destination"],
                                                protocol=path["protocol"],
                                                layer=net(decision["layer"]),
                                                decision=net(decision["decision"]),
                                                rules=shown(
                                                    sorted(
                                                        {
                                                            decision_rule(rule)
                                                            for rule in decision["rules"]
                                                        }
                                                    )
                                                ),
                                            ),
                                            (
                                                *refs,
                                                *(
                                                    (ref["key"], ref["region"])
                                                    for ref in decision["evidence_refs"]
                                                ),
                                            ),
                                        )
                                    )
                continue
            if kind == "cloudfront_entry_point":
                overview.append(
                    cited(
                        t(
                            "edge.public_entry",
                            **dict(
                                values,
                                aliases=shown(values["aliases"]),
                                exposure=t(values["exposure"]),
                            ),
                        ),
                        refs,
                    )
                )
                continue
            if id_ == "2.10":
                waf = t(f"edge.waf.{values['waf']}")
                if kind == "cloudfront_edge":
                    overview.append(
                        cited(
                            t(
                                "edge.distribution",
                                **dict(
                                    values,
                                    aliases=shown(values["aliases"]),
                                    policy=values["policy"] or label("unknown"),
                                    enabled=t(
                                        "edge.enabled"
                                        if values["enabled"] is True
                                        else "edge.disabled"
                                    ),
                                    waf=waf,
                                    web_acls=shown(values["web_acls"]),
                                    web_acl_id=values["web_acl_id"] or label("none"),
                                ),
                            ),
                            refs,
                        )
                    )
                    for origin in values["origins"]:
                        details.append(
                            cited(
                                t(
                                    "edge.origin",
                                    **dict(
                                        origin,
                                        distribution=values["resource"],
                                        bypass=t(f"edge.origin.{origin['bypass']}"),
                                        origin_type=t(
                                            f"edge.origin_type.{origin['origin_type'] or 'unknown'}"
                                        ),
                                        resource=origin["resource"] or origin["domain"],
                                        protocol=origin["protocol"] or label("unknown"),
                                        oac=origin["oac"] or label("none"),
                                        oai=origin["oai"] or label("none"),
                                    ),
                                ),
                                origin["refs"],
                            )
                        )
                else:
                    body = t(
                        f"edge.{kind}",
                        **dict(
                            values,
                            waf=waf,
                            web_acls=shown(values["web_acls"]),
                            cloudfront=t(f"edge.cloudfront.{values['cloudfront_status']}"),
                            distributions=shown(values["cloudfront"]),
                        ),
                    )
                    if values.get("default_disabled"):
                        body += " " + t("edge.default_disabled")
                    overview.append(cited(body, refs))
                continue
            if kind == "certificate":
                resource = values["resource"]
                certificate_type = values["type"]
                if certificate_type in ("AMAZON_ISSUED", "IMPORTED", "PRIVATE"):
                    certificate_type = t(f"acm.type.{certificate_type}")
                use = {True: "in_use", False: "orphaned", None: "unknown"}[values["in_use"]]
                key = values["algorithm"] or label("unknown")
                if values["key_bits"] is not None:
                    key = t("acm.key_size", algorithm=key, bits=values["key_bits"])
                if values["weak_rsa"]:
                    key += f" ({t('acm.weak_rsa')})"
                overview.append(
                    cited(
                        t(
                            "acm.certificate",
                            **dict(
                                values,
                                domain=values["domain"] or label("unknown"),
                                type=certificate_type or label("unknown"),
                                expiry=t(f"acm.expiry.{values['expiry']}"),
                                use=t(f"acm.use.{use}"),
                                key_info=key,
                                status=values["status"] or label("unknown"),
                                not_before=values["not_before"] or label("unknown"),
                                not_after=values["not_after"] or label("unknown"),
                                renewal=values["renewal"] or label("unknown"),
                            ),
                        ),
                        refs,
                    )
                )
                for field in ("wildcards", "sans"):
                    entries = values[field]
                    for start in range(0, len(entries), 4):
                        details.append(
                            cited(
                                t(
                                    f"acm.{field}",
                                    arn=resource,
                                    entries=shown(entries[start : start + 4]),
                                ),
                                (values["acm_ref"],),
                            )
                        )
                for source, entries in values["usage"]:
                    basis = tuple(
                        ref for ref in refs if ref[0] == source or ref == values["acm_ref"]
                    )
                    for start in range(0, len(entries), 4):
                        details.append(
                            cited(
                                t(
                                    "acm.usage",
                                    arn=resource,
                                    source=t(f"acm.source.{source}"),
                                    entries=shown(entries[start : start + 4]),
                                ),
                                basis,
                            )
                        )
                continue
            if kind in ("cloudfront_tls", "api_domain_tls"):
                default = values.get("default_certificate", False)
                overview.append(
                    cited(
                        t(
                            "edge.cloudfront_default_tls" if default else f"edge.{kind}",
                            **dict(
                                values,
                                status=t(f"tls_{values['status']}"),
                                policy=values["policy"] or label("unknown"),
                                certificates=shown(values["certificates"]),
                                ssl_support=values.get("ssl_support") or label("unknown"),
                                viewer_leg=t(
                                    f"edge.viewer_leg.{values.get('viewer_leg', 'not_checked')}"
                                ),
                                viewer_policies=shown(values.get("viewer_policies", ())),
                                endpoints=shown(values.get("endpoints", ())),
                                certificate=t("edge.default_certificate"),
                            ),
                        ),
                        refs,
                    )
                )
                continue
            if kind == "listener_tls":
                overview.append(
                    cited(
                        t(
                            kind,
                            **dict(
                                values,
                                port=values["port"] or label("unknown"),
                                policies=shown(values["policies"]),
                                protocols=shown(values["protocols"]),
                                status=t(f"tls_{values['status']}"),
                            ),
                        ),
                        refs,
                    )
                )
                for field in ("ciphers", "certificates"):
                    entries = values[field]
                    for start in range(0, len(entries) or 1, 8):
                        details.append(
                            cited(
                                t(
                                    field,
                                    listener=values["listener"],
                                    entries=shown(entries[start : start + 8]),
                                ),
                                refs,
                            )
                        )
                if values["certificates_gap"]:
                    details.append(cited(t("certificates_gap", listener=values["listener"]), refs))
                continue
            if kind == "open_group":
                values["exposure"] = t(values["exposure"])
                values["attachments"] = (
                    label("unknown") if values["attachments"] is None else values["attachments"]
                )
                if values["protocol"] == "all_traffic":
                    values["protocol"] = label("all_traffic")
                values["ports"] = (
                    label("all_ports")
                    if values["ports"] == "all_ports"
                    else values["ports"] or label("none")
                )
            elif kind in {"internet_acl_rule", "internet_acl_shadow"}:
                values["direction"] = label(values["direction"])
                if kind == "internet_acl_rule":
                    values["action"] = net("allow" if values["action"] == "allow" else "block")
                    values["ports"] = (
                        ranges((values["ports"],)) if values["ports"] else label("none")
                    )
            elif kind == "public_subnet":
                values["acl"] = values["acl"] or label("unknown")
            overview.append(cited(t(kind, **values), refs))
    pages = _pack_item_facts(
        anchor,
        chain(summaries, overview, details, coverage),
        heading=heading,
        compact=True,
        compact_body=_exposure_arn_compactor(view),
    )
    return _render_item_page(
        anchor, pages, page, project.account_id, heading=heading, language=language
    )


def _permission_page_index(details, primary_key):
    # Index the rendered detail bytes, not a second projection of the data. The
    # legacy pretty JSON and chunking (including inline citation breaks) stay intact.
    chunks, ends, pages = [], [], []
    for number, rows in enumerate(details, 1):
        for row in rows:
            if row.span is not None:
                chunks.append(row.body.partition("\n")[2])
                ends.append(row.span[1])
                pages.append(number)
    body = "".join(chunks)

    def pages_at(start, end):
        return pages[bisect_right(ends, start)], pages[bisect_left(ends, end)]

    fields = list(re.finditer(r'^  "([a-z_]+)": ', body, re.MULTILINE))
    sections, primary = {}, []
    row_start = re.compile(r"^    \{", re.MULTILINE)
    list_end = re.compile(r"^  ]", re.MULTILINE)
    for position, field in enumerate(fields):
        end = fields[position + 1].start() if position + 1 < len(fields) else len(body)
        sections[field[1]] = pages_at(field.start(), end)
        if field[1] == primary_key and (closing := list_end.search(body, field.end(), end)):
            offsets = [match.start() for match in row_start.finditer(body, field.end(), end)]
            offsets.append(closing.start())
            primary = [pages_at(start, stop) for start, stop in pairwise(offsets)]
    return primary, sections


def _permission_page_ranges(spans, prefix):
    ranges = []
    for start, end in sorted(set(spans)):
        if ranges and start <= ranges[-1][1] + 1:
            first, last = ranges[-1]
            ranges[-1] = first, max(last, end)
        else:
            ranges.append((start, end))

    def label(start, end):
        return str(start + prefix) if start == end else f"{start + prefix}-{end + prefix}"

    if len(ranges) > 10:
        return label(ranges[0][0], ranges[-1][1]) + " (span includes other rows)"
    return ",".join(label(*span) for span in ranges) or "-"


def _trail_summary_rows(destinations):
    if not destinations:
        return
    coverage = Counter(row["status"] for row in destinations["trail_coverage"])
    counts = ", ".join(f"{key}={len(destinations[key])}" for key in ("trails", "buckets", "keys"))
    statuses = ", ".join(f"{key}={n}" for key, n in sorted(coverage.items())) or "none reported"
    reason = f" {destinations['reason']}" if destinations.get("reason") else ""
    if destinations.get("bucket_listing"):
        codes = ", ".join(destinations["bucket_listing"])
        reason += (
            f" Limit: bucket listing unavailable ({codes}); bucket classes are unknown,"
            " never clean."
        )
    yield _FactRow(f"Trail destinations: {counts}. Region coverage: {statuses}.{reason}")
    yield _FactRow(destinations["scope"])
    sources = {
        token
        for section in ("trail_coverage", "trails", "buckets", "keys")
        for row in destinations[section]
        for field in ("source", "trail_source")
        if isinstance(token := row.get(field), TrailDestinationCitation)
    }
    # In a many-region account, keep each source whole and allow continuation pages.
    for source in sorted(sources):
        yield _FactRow(f"Trail destination source: {source}", emitted=frozenset({source}))


def _permission_summary_pages(
    item, summary, name, view, statuses, details, *, ecs_summary=None, ecs_footer=""
):
    primary, sections = _permission_page_index(details, PRIMARY_ROWS[item.id])
    totals = summary.totals(range(len(summary.primary)))
    status_tokens = set(_citation_footer(_fact_origins(view, {name: summary.fact})).splitlines())
    status_lines = []
    for row in statuses:
        # The fact covers global IAM sources. Leave any anomalous regional rows to details.
        if " | global | " in row.body or row.body.endswith(" | not collected"):
            status_lines.append(row.body)
            status_tokens.update(row.footer.splitlines())
    footer = "".join(f"\n{token}" for token in sorted(status_tokens) if token) + ecs_footer
    context = []
    if ecs_summary is not None:
        context.append(ecs_summary)
    if scps := summary.fact.get("service_control_policies"):
        context.append(f"SCP context: {scps['applicability']}; coverage: {scps['coverage']}.")
    if item.id in FAMILIES:
        context.append(
            "Families: "
            + (
                ", ".join(f"{k}={n}" for k, n in sorted(summary.families.items()))
                or "no saved signals"
            )
        )
    for family, coverage in summary.fact.get("family_coverage", {}).items():
        context.append(f"{family}: {coverage['status']}. {coverage['reason']}")
    if note := summary.fact.get("statement_index_note"):
        context.append(note)
    trail_rows = list(_trail_summary_rows(summary.fact.get("trail_destinations")))
    if trail_rows:
        context.append(trail_rows.pop(0).body)
    identities = [
        (f"Identity {_permission_label(identity)}", indices)
        for identity in sorted(summary.identities)
        for indices in (summary.by_identity[identity],)
    ]
    policies = (
        [
            (
                f"Policy {_permission_label(policy)}"
                + (f" ({_permission_label(owner)})" if owner else ""),
                indices,
            )
            for (policy, owner), indices in sorted(summary.policies.items())
        ]
        if item.id == "5.3"
        else []
    )
    index = [
        (label, summary.totals(indices), [primary[i] for i in indices])
        for label, indices in chain(identities, policies)
    ]
    heading = (
        f"Permissions summary\n{summary.scope}\n{COUNT_SCOPE[item.id]}\n"
        "Row gaps count unreadable documents and recorded statement gaps. "
        "A zero count does not fill a coverage gap.\n"
        f"Totals: identities={len(summary.identities)} | policies={len(summary.policies)} | "
        f"{summary.count_label}={totals.signals} | row gaps={totals.gaps} | "
        f"coverage gaps={len(summary.coverage_gaps)}\nCoverage: {summary.coverage}"
        + (" (assignments)" if item.id in {"5.1", "5.2", "5.10"} else "")
    )
    prefix = 1
    while True:
        continuation = f"Summary continues on pages 2-{prefix}. " if prefix > 1 else ""
        index_note = f"{continuation}Details start on page {prefix + 1}. Filter before paging."
        other = [
            f"{field} | pages={_permission_page_ranges([sections[field]], prefix)}"
            for field in (
                "assignment_gaps",
                "coverage_gaps",
                "permissions_boundaries",
                "service_control_policies",
                "trail_destinations",
                "matching_statements",
                "resource_declarations",
                "resource_coverage",
            )
            if field in sections and summary.fact[field]
        ]
        intro = _FactRow(
            _safe_text("\n".join((heading, index_note, *status_lines, *context, *other))), footer
        )
        index_rows = (
            _FactRow(
                f"{label} | {summary.count_label}={counts.signals} | gaps={counts.gaps} | "
                f"pages={_permission_page_ranges(spans, prefix)}",
                footer,
            )
            for label, counts, spans in index
        )
        pages = _pack_item_facts(item, chain((intro,), index_rows, trail_rows), compact=True)
        if len(pages) <= prefix:
            # Details use absolute page numbers. Repack if larger page numbers or
            # the continuation notice require more room than initially reserved.
            return pages
        prefix = len(pages)


def _permission_label(value):
    return _bounded(_safe_text(json.dumps(value, ensure_ascii=False)), 240, suffix="…")


def _filtered_permission_facts(item, name, summary, view, page, project, filters):
    account_id = project.account_id
    unknown, matching = summary.filtered(**filters)
    if unknown is not None:
        return _wrapped(_FACT_SOURCE, f"Unknown {unknown} for this saved Permissions fact.")
    if not matching:
        return _wrapped(
            _FACT_SOURCE, "No matching rows for the selected filters in this saved fact."
        )

    def rows():
        selected = matching
        note = ""
        if item.id == "5.3":
            language = resolve_project_language(project.language)
            project_policy = (
                _summarize_broad_item_policy if filters["policy"] is None else _compact_broad_policy
            )
            selected = [
                (project_policy(row, summary.assignees, language), keys) for row, keys in matching
            ]
            notes = _broad_item_notes([row for row, _ in selected], project)
            note = "".join(f"\n{text}" for text in notes.values())
        if filters.get("identity_kind") is not None or filters.get("administrative_only"):
            exact = {
                key: value
                for key, value in filters.items()
                if value is not None and value is not False
            }
            filter_note = " | " + engine_text(
                "report.iam.exact_filters",
                resolve_project_language(project.language),
                filters=json.dumps(exact, sort_keys=True),
            )
        else:
            filter_note = ""
        yield _FactRow(
            f"Filtered IAM observations | Coverage (unfiltered): {summary.coverage}"
            f"{filter_note}\n"
            f"{summary.scope}\nRead the unfiltered summary and index for coverage gaps "
            f"and other context.{note}"
        )
        if item.id in FAMILIES:
            fact = summary.filtered_statement_index(matching, filters["family"])
            if fact["matching_statements"]:
                fact["statement_index_note"] = summary.fact["statement_index_note"]
            yield from _derived_fact_rows(name, fact, view, account_id, None)
            return
        for observation, keys in selected:
            footer = _citation_footer(
                Origin(snapshot, key, "global")
                for key in keys
                if (source := view.get((key, "global"))) is not None
                for _, snapshot in (source,)
            )
            text, _ = _fact_json(observation)
            body = _safe_text(text)
            for chunk in _citation_chunks(
                body, _EVIDENCE_PAGE_PAYLOAD - len(footer) - 128, frozenset()
            ):
                yield _FactRow(chunk, footer)

    return _render_item_page(item, _pack_item_facts(item, rows(), compact=True), page, account_id)


def _phase_output(
    text: str,
    *,
    source: str = "phase status",
    account_id: str | None = None,
    origins: Iterable[Origin] = (),
    emitted: frozenset[str] = frozenset(),
) -> str:
    try:
        safe = _safe_text(text, account_id=account_id, emitted=emitted)
        footer = _citation_footer(origins)
        limit = _PHASE_PAYLOAD_LIMIT - len(footer)
        if limit <= len(_TRUNCATED):
            return _wrapped(source, "Phase data exceeded the output limit.")
        body = _bounded(safe, limit, emitted=emitted)
        return _wrapped(source, body, account_id=account_id, emitted=emitted) + footer
    except (CredentialLeakError, PrivacyLeakError):
        return _wrapped(source, "Phase data withheld by the privacy gate.")


def _live_citation_tokens(citations: Iterable[Citation]) -> tuple[str, ...]:
    # Bound the number and width of references without truncating the token itself.
    return tuple(
        dict.fromkeys(
            token
            for citation in citations
            if isinstance(citation, ArtefactCitation)
            and (token := live_citation_token(citation.path)) is not None
            and len(token) <= 84
        )
    )[:3]


def _point_live_citations(view: LogbookView, summary: PhaseSummary) -> dict[str, tuple[str, ...]]:
    entries = {row.entry.id: row.entry for row in view.current if not row.retracted}
    findings = view.findings()
    sources = {}
    for item in summary.items:
        if item.entry_id is None or item.basis is None:
            continue
        entry = entries.get(item.entry_id)
        if isinstance(entry, Finding) and entry.finding_id in findings:
            entry = findings[entry.finding_id].citation_entry
        if tokens := _live_citation_tokens(getattr(entry, "citations", ())):
            sources[item.item_id] = tokens
    return sources


def _phase_status_label(summary: PhaseSummary) -> str:
    suffix = " · with later evidence" if summary.later_evidence else ""
    return f"{summary.status}{suffix}"


def _last_closure_line(closure: PhaseClosed) -> str:
    ids = ", ".join(closure.declared_limitations) or "none"
    return f"Last closure — declared limitations: {ids}"


def _phase_script(
    directory: Path,
    phase: Phase,
    account_id: str,
    *,
    resume_in: ProjectLanguage | None = None,
    localize_region_item: bool = True,
) -> str:
    view = read_logbook(directory)
    summary = summarize_phase(phase.id, view, directory)
    namespace = {"phase-2": "exposure", "phase-3": "segmentation", "phase-6": "compute"}.get(
        phase.id
    )
    if phase.id == "phase-7":
        namespace = "data"
    if phase.id == "phase-8":
        namespace = "attack"
    localized = namespace is not None
    language = audit_language(directory) if localized else "en"

    scope_language = audit_language(directory) if phase.id == "phase-1" else language

    def script_field(field, label, value, *, item=None):
        if item == "1.3" and localize_region_item and scope_language == "es":
            return engine_text(
                f"segmentation.script.{field}",
                "es",
                value=engine_text(f"region_scope.script.{field}", "es", fallback=value),
            )
        if not localized:
            return f"{label}: {value}"
        key = f"{namespace}.script.{item}.{field}" if item else f"{namespace}.{field}"
        translated = engine_text(key, language, fallback=value)
        return engine_text(f"segmentation.script.{field}", language, value=translated)

    lines = [
        f"{phase.id}: {get_phase_title(phase.id, language) if localized else phase.title}",
        f"Account: {account_id}",
        script_field("objective", "Objective", phase.objective),
        script_field("milestone", "Milestone", phase.milestone),
        *([engine_text(f"{namespace}.limits", language)] if localized else []),
        *(
            [
                engine_text(
                    "phase9.overview.closed"
                    if phase_lifecycle_status("phase-8", read_logbook(directory))
                    is PhaseStatus.closed
                    else "phase9.overview",
                    audit_language(directory),
                )
            ]
            if phase.id == "phase-9"
            else []
        ),
        f"Status: {_phase_status_label(summary)}",
        *([_last_closure_line(summary.last_closure)] if summary.last_closure else []),
        f"Required progress: {summary.resolved_required}/{summary.total_required}",
        f"Required open: {', '.join(summary.required_open) or 'none'}",
        f"Required blocked: {', '.join(summary.required_blocked) or 'none'}",
        f"Optional not reviewed: {', '.join(summary.optional_not_reviewed) or 'none'}",
    ]
    if resume_in is not None:
        lines.insert(
            0,
            engine_text(
                "phase.resumed",
                resume_in,
                phase=phase.id,
                resolved=summary.resolved_required,
                total=summary.total_required,
            ),
        )
    if refusals := unresolved_item_refusals(directory, phase, view):
        lines.append(engine_text("scribe.refusals.unresolved", audit_language(directory)))
        lines.extend(f"- {_refusal_text(notice)}" for notice in refusals.values())
    lines.extend(("", "Item | Title | Requirement | State | Base"))
    reviews = {current.entry.id: current.entry for current in view.by_type("item_reviewed")}
    sources = _point_live_citations(view, summary)
    for item, result in zip(phase.items, summary.items, strict=True):
        kind = (
            "required"
            if item.required
            or (
                item.required_when_phase_closed is not None
                and phase_lifecycle_status(item.required_when_phase_closed, view)
                is PhaseStatus.closed
            )
            else "optional"
        )
        if item.id == "9.10":
            kind = engine_text("phase9.script.conditional_required", audit_language(directory))
        basis = ITEM_BASIS_LABEL[result.basis] if result.basis is not None else "-"
        title = get_item_title(item.id, language) if localized else item.title
        lines.extend(
            (
                f"{item.id} | {title} | {kind} | {result.state} | {basis}",
                script_field("question", "Question", item.question, item=item.id),
                script_field("why", "Why it matters", item.why_it_matters, item=item.id),
            )
        )
        if item.id == "1.3":
            lines.append(script_field("background", "Background", item.background, item=item.id))
            if not result.entry_id:
                lines.extend(region_scope_guidance(view, scope_language))
        elif phase.id == "phase-4" and item.background:
            lines.append(f"Background: {item.background}")
        elif localized and item.background:
            if item.id == "3.12":
                lines.append(engine_text("segmentation.process", language))
            else:
                lines.append(
                    script_field("background", "Background", item.background, item=item.id)
                )
        review = reviews.get(result.entry_id)
        if isinstance(review, ItemReviewed) and review.reason:
            reason = _safe_text(review.reason, account_id=account_id)
            lines.append(f"Review reason: {_bounded(reason, 1024)}")
        lines.extend(f"Source: {token}" for token in sources.get(item.id, ()))
        for problem in result.problems:
            reason = _safe_text(problem.reason, account_id=account_id)
            lines.append(f"Progress problem: {_bounded(reason, 1024)}")
    return "\n".join(lines)


def _inline_on_page(body: str, emitted: frozenset[str]) -> frozenset[str]:
    return frozenset(m[0] for m in _EVIDENCE_REFERENCE.finditer(body) if m[0] in emitted)


def _citation_chunks(
    body: str, size: int, emitted: frozenset[str], *, lines: bool = False
) -> Iterator[str]:
    # With no registered inline citations, retain the original line-based fact splitting.
    references = (
        (m for m in _EVIDENCE_REFERENCE.finditer(body) if m[0] in emitted) if emitted else iter(())
    )
    reference = next(references, None)
    start = 0
    while start < len(body):
        end = min(start + size, len(body))
        if lines and end < len(body):
            newline = body.rfind("\n", start, end)
            if newline >= start:
                end = newline + 1
        while reference is not None and reference.end() <= end:
            reference = next(references, None)
        if reference is not None and start < reference.start() <= end < reference.end():
            end = reference.start()
            # Keep the JSON opening quote with an inline citation so a continuation
            # cannot look like the start of the evidence footer.
            if end > start + 1 and body[end - 1] == '"':
                end -= 1
        yield body[start:end]
        start = end


def _evidence_page(
    text: str,
    page: int,
    footer: str,
    *,
    uncapped: bool = False,
    emitted: frozenset[str] = frozenset(),
    source: str = _EVIDENCE_SOURCE,
    lines: bool = False,
    lead: str | None = None,
) -> str:
    safe = _safe_text(text, emitted=emitted)
    # Defuse the entire payload before splitting so a marker cannot straddle pages.
    _, _, body_and_close = _wrapped(source, safe, emitted=emitted).partition("\n")
    body, _, _ = body_and_close.rpartition("\n")
    if not uncapped:
        body = _bounded(body, READ_EVIDENCE_CHAR_LIMIT, emitted=emitted)
    overhead = len(_wrapped(source, "")) + len(f"Page {len(body)} of {len(body)}\n")
    # A lead line sits between the page header and the evidence block; it takes room too.
    lead_line = f"{lead}\n" if lead else ""

    def paginate(reserve: int) -> tuple[int, list[str], int]:
        size = min(
            _EVIDENCE_PAGE_PAYLOAD,
            _EVIDENCE_PAGE_LIMIT - overhead - len(footer) - len(lead_line) - reserve,
        )
        if size <= 0:
            return size, [], 0
        chunks = (
            list(_citation_chunks(body, size, emitted, lines=lines)) if emitted or lines else []
        )
        total = len(chunks) if chunks else max(1, (len(body) + size - 1) // size)
        return size, chunks, total

    size, chunks, total = paginate(0)
    if total > 1:
        # Only a multi-page read gets the long-read line, so only then is its room reserved.
        size, chunks, total = paginate(_LONG_READ_RESERVE)
    if size <= 0:
        return _wrapped(source, "Evidence citations exceeded the output limit.")
    if not 1 <= page <= total:
        return _wrapped(source, f"Page out of range; choose 1 to {total}.")
    start = (page - 1) * size
    chunk = chunks[page - 1] if chunks else body[start : start + size]
    block = _wrapped(source, chunk, emitted=_inline_on_page(chunk, emitted) if emitted else emitted)
    result = f"Page {page} of {total}\n{lead_line}{block}{footer}"
    if len(result) > _EVIDENCE_PAGE_LIMIT:
        return _wrapped(source, "Evidence page exceeded the output limit.")
    return result


def _index_rows(view: SnapshotView, service: str | None, region: str | None) -> Iterator[str]:
    by_key = defaultdict(list)
    for (key, where), (entry, _) in sorted(view.items()):
        if service is not None and key.partition("/")[0] != service:
            continue
        if region is not None and where != region:
            continue
        by_key[key].append(f"{where}: {entry.status.value}")
    for key, outcomes in by_key.items():
        label = _evidence_type_name(key)
        for start in range(0, len(outcomes), _INDEX_REGIONS_PER_ROW):
            regions = ", ".join(outcomes[start : start + _INDEX_REGIONS_PER_ROW])
            yield f"{label} | {key} | {regions}"


def _index_pages(rows: Iterable[str]) -> list[str]:
    max_row_chars = _EVIDENCE_PAGE_PAYLOAD - len(_INDEX_HEADER) - 1
    pages = []
    lines = [_INDEX_HEADER]
    used = len(_INDEX_HEADER)
    for row in rows:
        safe = _bounded(_safe_text(row), max_row_chars)
        if len(lines) > _INDEX_ROWS_PER_PAGE or used + 1 + len(safe) > _EVIDENCE_PAGE_PAYLOAD:
            pages.append("\n".join(lines))
            lines = [_INDEX_HEADER]
            used = len(_INDEX_HEADER)
        lines.append(safe)
        used += 1 + len(safe)
    if len(lines) > 1:
        pages.append("\n".join(lines))
    return pages


def _missing_evidence_selector(view: SnapshotView, key: str, region: str | None) -> str | None:
    if region is not None and (key, region) in view:
        return None
    regions = sorted(where for candidate, where in view if candidate == key)
    if regions:
        return "Available regions for this key: " + ", ".join(regions)
    # Compare common API-style guesses with stored keys without accepting them as aliases.
    query = re.sub(r"[:.](?:(?:describe|list|get)_?)?", "/", key[:256].lower())
    matches = get_close_matches(query, {candidate for candidate, _ in view}, n=3, cutoff=0)
    if not matches:
        return "Unknown evidence key; there are no indexed keys in the current snapshot."
    return "Unknown evidence key in the current snapshot. Closest keys: " + ", ".join(matches)


def _resolve_phase_id(selector: str | int, project: ProjectModel) -> str:
    language = resolve_project_language(project.language)
    matches = matching_phase_ids(selector, language)
    if len(matches) == 1:
        return matches[0]
    problem = "phase.discovery.ambiguous" if matches else "phase.discovery.unknown"
    lines = [engine_text(problem, language), engine_text("phase.discovery.valid", language)]
    lines.extend(
        f"{info.id}: {get_phase_title(info.id, language)}"
        for info in list_phases()
        if info.available
    )
    raise CatalogError("\n".join(lines))


def _with_closure_phase_aliases(slug: str, root: Path) -> ServerMiddleware:
    """Adapt explicit close/reopen selectors before the existing lifecycle tools run."""
    # Keep the separately registered closure tools and their confirmation logic unchanged.
    tools = ("phase_close", "phase_reopen")
    help_text = (
        "Use phase-N (for example phase-1), a phase number, fase 1 / phase 1 / phase_1, "
        "or an unambiguous English or project-language title."
    )

    async def middleware(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        if ctx.method == "tools/list":
            result = await call_next(ctx)
            if isinstance(result, dict):
                for tool in result.get("tools", []):
                    if tool["name"] not in tools:
                        continue
                    tool["description"] = f"{tool['description']} {help_text}"
                    schema = tool["inputSchema"]["properties"]["phase_id"]
                    options = (
                        schema.pop("anyOf") if "anyOf" in schema else [{"type": schema.pop("type")}]
                    )
                    schema["anyOf"] = [*options, {"type": "integer"}]
            return result

        params = ctx.params or {}
        if ctx.method == "tools/call" and params.get("name") in tools:
            arguments = params.get("arguments")
            selector = arguments.get("phase_id") if isinstance(arguments, dict) else None
            if isinstance(selector, str) or type(selector) is int:
                try:
                    project = await asyncio.to_thread(load_project, slug, base=root)
                    phase_id = _resolve_phase_id(selector, project)
                except ProjectError:
                    pass  # Let the original tool report project access failures.
                except CatalogError as exc:
                    return CallToolResult(
                        content=[TextContent(type="text", text=_phase_output(str(exc)))]
                    )
                else:
                    # Only rewrite the selector. Request state and answers still reach
                    # the original confirmation resolvers and their staleness guards.
                    ctx = replace(
                        ctx, params={**params, "arguments": {**arguments, "phase_id": phase_id}}
                    )
        return await call_next(ctx)

    return middleware


def _item_phase_id(item_id: str) -> str | None:
    for phase_id in sorted(_NAME_WITHHELD_PHASES):
        if any(item.id == item_id for item in get_phase(phase_id).items):
            return phase_id
    return None


def _phase_facts_name_phase(project: ProjectModel, item_id: str | None) -> str | None:
    """The name-withholding phase a phase fact request reads: the item's, else the active one."""
    phase_id = _item_phase_id(item_id) if item_id else project.active_phase
    return phase_id if phase_id in _NAME_WITHHELD_PHASES else None


def _release_text(
    directory: Path, project: ProjectModel, text: str, allowed_emails: frozenset[str]
) -> str:
    """Last step for tool text: account ids and email addresses are masked."""
    from drystone.privacy.account_aliases import mask_tool_accounts

    return mask_tool_accounts(text, directory, project.account_id, project.language, allowed_emails)


def _with_account_privacy(slug: str, root: Path) -> ServerMiddleware:
    async def middleware(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        if ctx.method != "tools/call":
            return await call_next(ctx)
        try:
            project = await asyncio.to_thread(load_project, slug, base=root)
            directory = project_dir(slug, base=root)
        except ProjectError:
            return await call_next(ctx)
        params = ctx.params or {}
        emails = await asyncio.to_thread(_sns_destinations, directory)
        allowed = emails if _detail_requested(params) else frozenset()
        token = _ACCOUNT_PRIVACY.set((directory, project.account_id, project.language, allowed))
        try:
            result = await call_next(ctx)
        finally:
            _ACCOUNT_PRIVACY.reset(token)
        if isinstance(result, CallToolResult):
            for block in result.content:
                if isinstance(block, TextContent):
                    block.text = await asyncio.to_thread(
                        _release_text, directory, project, block.text, allowed
                    )
        elif isinstance(result, dict):
            for block in result.get("content", []):
                if block.get("type") == "text":
                    block["text"] = await asyncio.to_thread(
                        _release_text, directory, project, block["text"], allowed
                    )
        return result

    return middleware


# Only well-formed citations pass unchanged; anything else in double brackets is scrubbed.
_CITATION_TOKEN = re.compile(
    r"\[\[(?:evidence|file|fact):[A-Za-z0-9_./@-]+(?:(?:, |; )[A-Za-z0-9_./@-]+)*\]\]"
)


def _current_names(directory: Path) -> frozenset[str]:
    """Every name in the current snapshot: a phase fact can show a name from any evidence key.

    A damaged or misplaced entry must not fail the read that is being scrubbed. The fact readers
    already leave unverified entries out of their output, so the fallback takes names from every
    entry that parses, in every snapshot. That is a superset, and withholding more is safe.
    """
    try:
        view = current_snapshot(directory)
    except (OSError, ValueError):
        return _parsable_entry_names(directory)
    if view is None:
        return frozenset()
    names: set[str] = set()
    for (_key, _region), (entry, _snapshot) in view.items():
        _collect_fact_names(entry.data, names)
    return frozenset(names - {""})


def _parsable_entry_names(directory: Path) -> frozenset[str]:
    names: set[str] = set()
    for path in sorted((directory / "snapshots").glob("*/evidence/**/*.json")):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            data = entry.get("data") if isinstance(entry, dict) else None
        except (OSError, ValueError):
            continue
        _collect_fact_names(data, names)
    return frozenset(names - {""})


def _withhold_rendered_names(text: str, names: Collection[str], keep: Collection[str] = ()) -> str:
    """Withhold names and customer ARNs left in rendered phase text, keeping citations intact.

    Each ARN in `keep` is shown exactly as written; it is the caller's own identity, not a name.
    """
    _, pattern = _name_placeholders({name for name in names if name})
    kept = list(dict.fromkeys(arn for arn in keep if arn))

    def scrub(segment: str) -> str:
        for index, arn in enumerate(kept):
            segment = segment.replace(arn, f"\x00{index}\x00")
        segment = _CUSTOMER_ARN.sub("[ARN withheld]", segment)
        if pattern:
            segment = pattern.sub("[name withheld]", segment)
        for index, arn in enumerate(kept):
            segment = segment.replace(f"\x00{index}\x00", arn)
        return segment

    parts: list[str] = []
    position = 0
    for token in _CITATION_TOKEN.finditer(text):
        parts.append(scrub(text[position : token.start()]))
        parts.append(token.group(0))
        position = token.end()
    parts.append(scrub(text[position:]))
    return "".join(parts)


_NAME_TOOLS = frozenset({"phase_facts", "read_evidence"})


def _audit_identity_arns(directory: Path, project: ProjectModel) -> tuple[str, ...]:
    """The recorded and collecting identities of item 1.1: the auditor's own ARNs, shown as is."""
    recorded = resolve_audit_identity(directory, project)
    collecting = collecting_identity(directory, project)
    return tuple(identity.arn for identity in (recorded, collecting) if identity)


def _with_name_withholding(slug: str, root: Path) -> ServerMiddleware:
    """Catch names that a phase fact renders outside the fact-level rules, unless detail is set."""

    async def middleware(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        result = await call_next(ctx)
        params = ctx.params or {}
        if ctx.method != "tools/call" or params.get("name") not in _NAME_TOOLS:
            return result
        arguments = params.get("arguments") or {}
        if arguments.get("detail") is True:
            return result
        try:
            project = await asyncio.to_thread(load_project, slug, base=root)
        except ProjectError:
            return result
        if arguments.get("item_id"):
            phase_id = f"phase-{str(arguments['item_id']).split('.')[0]}"
        elif arguments.get("topic"):
            phase_id = "phase-1"
        else:
            phase_id = project.active_phase
        raw_key = params.get("name") == "read_evidence" and arguments.get("key") is not None
        if phase_id not in _NAME_WITHHELD_PHASES and not raw_key:
            return result
        directory = project_dir(slug, base=root)
        names = await asyncio.to_thread(_current_names, directory)
        keep: tuple[str, ...] = ()
        if arguments.get("item_id") == "1.1" and phase_id == "phase-1":
            keep = await asyncio.to_thread(_audit_identity_arns, directory, project)
        if isinstance(result, CallToolResult):
            for block in result.content:
                if isinstance(block, TextContent):
                    block.text = _withhold_rendered_names(block.text, names, keep)
        elif isinstance(result, dict):
            for block in result.get("content", []):
                if block.get("type") == "text":
                    block["text"] = _withhold_rendered_names(block["text"], names, keep)
        return result

    return middleware


_PAGE_ONE_HEADER = re.compile(r"(?:Page 1 of|Página 1 de) (\d+)\n")


def _project_language(slug: str, root: Path) -> str:
    try:
        return resolve_project_language(load_project(slug, base=root).language)
    except ProjectError:
        return resolve_project_language()


def _long_read_notice(slug: str, root: Path) -> Callable[[Callable[..., str]], Callable[..., str]]:
    """Open page 1 of a multi-page read with one notice line naming the page count."""

    def decorate(read: Callable[..., str]) -> Callable[..., str]:
        @functools.wraps(read)
        def announce(*args: object, **kwargs: object) -> str:
            output = read(*args, **kwargs)
            match = _PAGE_ONE_HEADER.match(output)
            if match is None or int(match[1]) < 2:
                return output
            notice = engine_text("read.long", _project_language(slug, root), pages=match[1])
            return f"{output}\n{notice}"

        return announce

    return decorate


def register_reading_tools(server: MCPServer, slug: str, root: Path) -> None:
    """Bind reading and phase-start tools to one saved project."""
    server.middleware.insert(0, _with_refusal_notice(root / slug))
    server.middleware.append(_with_closure_phase_aliases(slug, root))
    server.middleware.append(_with_account_privacy(slug, root))
    server.middleware.append(_with_name_withholding(slug, root))

    @server.tool(structured_output=False)
    def phase_start(phase_id: str | StrictInt) -> str:
        """Start or resume a catalog phase and return its script and progress.

        Resuming makes an in-progress phase active without adding a logbook entry.
        Use phase_reopen for a closed phase.
        Use phase-N (for example phase-1), a phase number, fase 1 / phase 1 / phase_1,
        or an unambiguous English or project-language title.
        """
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            phase = get_phase(_resolve_phase_id(phase_id, project))
            view = read_logbook(directory)
            status = phase_lifecycle_status(phase.id, view)
            if status is PhaseStatus.closed:
                raise ProgressError(
                    f"phase {phase.id} is already started or closed. Use phase_reopen to reopen it."
                )
            updated = project.model_copy(update={"active_phase": phase.id, "active_item": None})
            credential_notice = None
            if status is PhaseStatus.in_progress:
                require_phase_prerequisite(directory, phase.id, view)
                if phase.id in ("phase-2", "phase-3"):
                    propose_predefined_findings(directory, project.language, phase_id=phase.id)
                elif phase.id == "phase-6":
                    _propose_older_instance_metadata(directory, project)
                    _propose_mutable_image_tags(directory, project)
                    _propose_scan_gap(directory, project)
                    _propose_open_vulnerabilities(directory, project)
                    _propose_container_finding(directory, project)
                if phase.id == "phase-7":
                    _propose_key_rotation(directory, project)
                    _propose_store_encryption_findings(directory, project)
                    _propose_key_policy_findings(directory, project)
                    _propose_managed_secret_findings(directory, project)
                    credential_notice = _propose_credential_findings(directory, project)
                    _propose_shared_account_findings(directory, project)
                if phase.id == "phase-9":
                    _propose_detection_gaps(directory, project)
                    _propose_alert_chain_gaps(directory, project)
                script = _phase_script(
                    directory,
                    phase,
                    project.account_id,
                    resume_in=resolve_project_language(project.language),
                )
                if credential_notice:
                    script = f"{credential_notice}\n{script}"
                save_project(slug, updated, base=root)
                return _phase_output(script, account_id=project.account_id)

            started = start_phase(directory, phase.id)
            save_project(slug, updated, base=root)
            if phase.id == "phase-1":
                address_identity(directory)
            elif phase.id in ("phase-2", "phase-3", "phase-4"):
                propose_predefined_findings(directory, project.language, phase_id=phase.id)
            elif phase.id == "phase-6":
                _propose_older_instance_metadata(directory, project)
                _propose_mutable_image_tags(directory, project)
                _propose_scan_gap(directory, project)
                _propose_open_vulnerabilities(directory, project)
                _propose_container_finding(directory, project)
            elif phase.id == "phase-7":
                _propose_key_rotation(directory, project)
                _propose_store_encryption_findings(directory, project)
                _propose_key_policy_findings(directory, project)
                _propose_managed_secret_findings(directory, project)
                credential_notice = _propose_credential_findings(directory, project)
                _propose_shared_account_findings(directory, project)
            elif phase.id == "phase-9":
                _propose_detection_gaps(directory, project)
                _propose_alert_chain_gaps(directory, project)
            script = _phase_script(directory, phase, project.account_id)
            warnings = [credential_notice] if credential_notice else []
            for label, items in (
                ("Earlier required items open", started.earlier_required_open),
                ("Earlier required items blocked", started.earlier_required_blocked),
            ):
                if items:
                    warnings.append(f"{label}: " + ", ".join(f"{p}/{i}" for p, i in items))
            return _phase_output(
                "\n".join(["Phase started.", *warnings, script]), account_id=project.account_id
            )
        except (CatalogError, ProgressError) as exc:
            return _phase_output(str(exc))
        except (LogbookError, OSError, ProjectError):
            return _phase_output("Could not complete phase start; check the saved phase status.")
        except (CredentialLeakError, PrivacyLeakError):
            return _phase_output("Phase data withheld by the privacy gate.")

    @server.tool(structured_output=False)
    def phase_status(phase_id: str | StrictInt | None = None) -> str:
        """Read the selected phase (the active phase by default), script and progress.

        Use phase-N (for example phase-1), a phase number, fase 1 / phase 1 / phase_1,
        or an unambiguous English or project-language title.
        """
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            selected = (
                project.active_phase if phase_id is None else _resolve_phase_id(phase_id, project)
            )
            try_address_identity(directory)
            if selected is None:
                return _phase_output("No active phase.")
            return _phase_output(
                _phase_script(
                    directory, get_phase(selected), project.account_id, localize_region_item=False
                ),
                account_id=project.account_id,
            )
        except CatalogError as exc:
            return _phase_output(str(exc))
        except (LogbookError, OSError, ProjectError):
            return _phase_output("Phase status is unavailable.")
        except (CredentialLeakError, PrivacyLeakError):
            return _phase_output("Phase data withheld by the privacy gate.")

    @server.tool(structured_output=False)
    def grouped_identities(item_ids: list[str], page: int = 1, detail: bool = False) -> str:
        """Group saved identity-bearing items by identity; page 1 shows all coverage limits.

        Supported items: 5.9, 5.10, 7.5. Item 1.6 is not applicable: it
        records security services by region, not identities. Every identity is shown as
        kind/name. Names are withheld by default; pass detail=true only when the auditor
        asks for names, and the response then says that detail was requested.
        """
        source = _FACT_SOURCE
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            language = resolve_project_language(project.language)
            es = language == "es"
            if (
                not item_ids
                or len(item_ids) != len(set(item_ids))
                or any(key not in {"1.6", "5.9", "5.10", "7.5"} for key in item_ids)
            ):
                return _wrapped(source, "Choose distinct items from 5.9, 5.10, 7.5 and 1.6.")
            if page < 1:
                return _wrapped(source, "Page must start at 1.")
            grouped = defaultdict(dict)
            limits = []
            if "1.6" in item_ids:
                limits.append(
                    "1.6: no aplica; registra servicios por región, no identidades."
                    if es
                    else "1.6: not applicable; records services by region, not identities."
                )
            for key in item_ids:
                if key not in {"5.9", "5.10"}:
                    continue
                view, unverified = _security_control_view(directory, project)
                if view is None:
                    limits.append(
                        f"{key}: " + ("sin instantánea actual" if es else "no current snapshot")
                    )
                    continue
                item = next(row for row in get_phase("phase-5").items if row.id == key)
                name = next(name for ref in item.evidence for name in ref.facts)
                fact = run_fact(
                    name,
                    get_phase("phase-5"),
                    view,
                    account_id=project.account_id,
                    partition=project.partition,
                    unverified_sources=unverified,
                    trail_sources=_trail_sources(directory, project) if key == "5.9" else None,
                    **(_data_access_sources(directory, project) if key == "5.10" else {}),
                )
                summary = PermissionSummary(
                    key,
                    fact,
                    {
                        source_key: entry
                        for (source_key, region), (entry, _) in view.items()
                        if region == "global"
                    },
                )
                origins = tuple(_fact_origins(view, {name: fact}))
                # Only identities with a signal are grouped; reviewed identities with none are not.
                for identity, indices in summary.by_identity.items():
                    if summary.totals(indices).signals:
                        grouped[_grouped_identity_form(identity)][key] = origins
                limits.append(
                    f"{key}: {summary.scope}; {summary.coverage}; "
                    f"coverage gaps={len(summary.coverage_gaps)}; "
                    f"unverified sources={len(unverified)}"
                )
            if "7.5" in item_ids:
                item = next(row for row in get_phase("phase-7").items if row.id == "7.5")
                routes, route_limits = _store_access_routes_pages(
                    directory,
                    item,
                    project,
                    1,
                    region=None,
                    resource_type=None,
                    resources=None,
                    identity=None,
                    route=None,
                    grouped=True,
                )
                for identity, origins in routes.items():
                    grouped[_grouped_identity_form(identity)]["7.5"] = tuple(origins)
                limits.extend(route_limits)
            title = "Identidades por punto" if es else "Identities by item"
            item = next(row for row in get_phase("phase-5").items if row.id == "5.10")
            header = f"{title} | " + ", ".join(item_ids)
            count = len(grouped)
            # Default mode: every name in the rows and limits becomes [name N], as in phase 4.
            names = {identity.partition("/")[2] for identity in grouped} - {""}

            def shown(text: str) -> str:
                return text if detail else _withhold_text_block(text, names)

            notice = engine_text(
                "facts.names.requested" if detail else "facts.names.withheld", language
            )
            summary_row = _FactRow(
                (f"Identidades distintas: {count}. " if es else f"Distinct identities: {count}. ")
                + ("Límites: " if es else "Limits: ")
                + shown("; ".join(limits))
                + f" {notice}"
            )
            rows = []
            for identity, items in sorted(grouped.items()):
                origins = {origin for values in items.values() for origin in values}
                rows.append(
                    _FactRow(
                        f"{_bounded(_safe_text(shown(identity)), 280)} | "
                        + ", ".join(k for k in item_ids if k in items),
                        _citation_footer(sorted(origins, key=str)[:12]),
                    )
                )
            details = _pack_item_facts(item, rows, compact=True, heading=header)
            pages = [[summary_row]] + details if rows else [[summary_row]]
            return _render_item_page(
                item, pages, page, project.account_id, heading=header, language=language
            )
        except (CatalogError, LogbookError, OSError, ProjectError, ValueError, KeyError) as exc:
            return _wrapped(source, f"Grouped identities unavailable: {type(exc).__name__}.")

    @server.tool(structured_output=False)
    @_long_read_notice(slug, root)
    def phase_facts(
        item_id: str | None = None,
        topic: str | None = None,
        page: int = 1,
        identity: str | None = None,
        policy: str | None = None,
        family: str | None = None,
        identity_kind: str | None = None,
        administrative_only: bool = False,
        region: str | None = None,
        vpc: str | None = None,
        resources: list[str] | None = None,
        runtime: str | None = None,
        role: str | None = None,
        resource_type: str | None = None,
        severity: str | None = None,
        exposure: str | None = None,
        route: str | None = None,
        detail: bool = False,
    ) -> str:
        """Read item tables, item evidence and facts, phase facts, or a snapshot topic.

        Facts of phases 1 to 5 withhold identity, role and resource names by default and return
        classes, counts, regions and citations only. Pass detail=true only when the auditor asks
        for names; the response then says that detail was requested. Other phases ignore detail.

        For 5.1–5.4, 5.9 and 5.10, start at page 1 for the summary and detail page index.
        Filter saved IAM rows by exact identity name, kind/name or ARN, or policy name
        or ARN. Filter by identity_kind=user, role or group; on 5.1 only,
        administrative_only=true selects identities with recorded administrative grants.
        Filter 5.9 signals by logging, detection and configuration, or network;
        filter 5.10 signals by secret reads, decryption, or data store reads. Combine
        filters to narrow the results; filtered pages start at 1.
        Other items without tables return catalog facts and evidence status starting at 1.
        For 1.3, start at page 1 for the auditor's region scope and any outside-scope counts.
        Request inventory detail only to answer an auditor question about particular resources.
        For 1.4 and 1.9, start at page 1 for inventory coverage and limits;
        filter detail by exact region and/or inventory resource_type (without inventory/).
        For phase 2, start at page 1 for the summary; filter by exact confirmed region or global.
        Item 2.12 also accepts us-east-1 for ACM evidence collected for CloudFront.
        For 3.1–3.8, start at page 1 for the summary; filter by exact region and/or VPC ID.
        For 3.5, omit resources to propose candidates. To calculate segmentation, pass only
        auditor-confirmed resource IDs, ARNs or ENI IDs.
        For 6.1, start at page 1 for the inventory summary; filter by exact region and/or
        resources (IDs, names or ARNs).
        For 6.2, start at page 1 for the runtime inventory summary; filter by exact region and/or
        runtime (runtime name, layer ARN, image ID, container image or platform).
        For 6.3, start at page 1 for the workload roles summary; filter by exact region and/or
        role ARN (role).
        For 6.4, start at page 1 for the code change permissions summary. Filter by exact region,
        identity (name, kind/name or ARN), and/or workload (resources: exact name, ID or ARN).
        For 6.5, start at page 1 for the instance metadata summary; filter by exact region
        and/or resources (instance ID, launch template ID or launch template name).
        For 6.6, start at page 1 for the images and patches summary; filter by exact region
        and/or resources (AMI ID or ECR repository name or ARN).
        For 6.7, start at page 1 for the scan coverage summary; filter by exact region and/or
        Inspector resource type (resource_type, e.g. AWS_EC2_INSTANCE).
        For 6.8, start at page 1 for the open findings summary; filter by exact region, exact
        severity (CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL or UNTRIAGED), exact internet
        exposure state derived from phase 2 evidence (exposure: exposed, not_shown or unknown;
        unknown never means not exposed) and/or Inspector resource type (resource_type, e.g.
        AWS_EC2_INSTANCE).
        For 6.9, start at page 1 for the container review summary. Filter by exact region
        and/or resources (ECS definition ARN or EKS cluster name).
        For 6.10, start at page 1 for the deployment chain summary. Filter by exact region
        and/or resources (CodePipeline pipeline name or CodeBuild project name).
        For 6.11, start at page 1 for the instance access summary; filter by exact region
        and/or resources (instance ID or EC2 key pair name).
        For 7.1, start at page 1 for the data store inventory. Filter by exact region
        (unknown for bucket locations not saved), resource_type (store type code shown
        in the summary), and/or resources (exact saved identifiers).
        For 7.2 and 7.8, start at page 1 for the encryption review. Filter by exact
        region (unknown for unresolved bucket locations), resource_type (store type
        code shown in rows), and/or resources (exact saved identifiers).
        For 7.3, start at page 1 for key inventory. Filter by exact key region,
        resources (key ID, ARN or alias), and/or resource_type (dependency type code).
        For 7.4, start at page 1. Filter by exact region, resources (key ID or ARN),
        identity (principal identifier or external account ID), and/or resource_type
        (policy or grant).
        For 7.5, start at page 1 for declared access routes. Filter by exact region,
        store type (resource_type), saved store identifiers (resources), identity, or
        route (direct, administrative, indirect).
        For 7.6, start at page 1 for the managed secrets summary and limits. Filter by exact
        region, resource_type (secret or parameter), and/or resources (name, displayed ID, ARN
        or key reference).
        For 7.7, start at page 1 for credential marker counts and coverage. Filter markers
        by exact region and/or resource_type (source code shown on page 1).
        For 7.9, start at page 1 for the backups and recovery summary with sensitivity
        counts and coverage limits. Filter by exact region (unknown for bucket
        locations not saved), resource_type (store type code shown in the summary) and/or
        resources (exact saved identifiers).
        For 7.10, start at page 1 for retention, expiry and coverage limits. Filter by
        exact region, resource_type (store type, log_group or backup_plan) and/or
        resources (exact saved identifiers).
        For 7.12, start at page 1 for Macie state, classification jobs and limits. Filter
        by exact region, resource_type (session or classification_job) and/or resources
        (exact job IDs).
        For 7.13, start at page 1 for credential marker and Macie finding counts and limits.
        Filter by exact region, resource_type (marker_group, macie_type, macie_severity or
        macie_bucket) and/or resources (exact source code, finding type, severity or bucket).
        For 7.11, start at page 1. Filter by exact source region, resource_type (type
        code shown in rows), resources (resource ID, name or ARN shown in rows), and/or
        identity (external account ID or named principal).
        For 9.6, start at page 1 for detection coverage per enabled region. Filter by exact
        region and/or resource_type (guardduty, securityhub, config, config_delivery or
        config_aggregator).
        For 9.7, start at page 1 for open detection finding counts and Config rule counts.
        Filter by exact region and/or resource_type (guardduty, securityhub or config_rules).
        For 9.8, start at page 1 for alarm chains per event family and limits. Filter by exact
        region and/or resource_type (access, identity, log_tampering, keys, data or network).
        For 9.9, start at page 1 for notification topics and their subscriptions. Filter by exact
        region. Item 9.12 is a lead only and takes no filters.
        For 9.5, start at page 1 for log sources per family and limits. Filter by exact
        region and/or resource_type (flow_logs, load_balancers, cloudfront, waf, api, buckets
        or functions). For 9.11, start at page 1 for log destinations by class and account
        position. Filter by exact region. Items 9.5 and 9.11 propose no findings.
        Topics: regions, resources, network, security_services, coverage.
        """
        source = _FACT_SOURCE
        if identity is not None:
            refusal = _identity_filter_refusal(slug, root, detail=detail, item_id=item_id)
            if refusal is not None:
                return _wrapped(source, refusal)
        if (
            item_id in ("8.1", "8.2", "8.3", "8.4", "8.5", "8.6", "8.7", "8.8", "8.9")
            and topic is None
        ):
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, policy, family, route)
                ):
                    return _wrapped(source, engine_text("attack.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-8").items if candidate.id == item_id
                )
                handler = {
                    "8.3": _attack_internet_data_pages,
                    "8.4": _attack_identity_admin_pages,
                    "8.5": _attack_component_pages,
                    "8.6": _attack_third_party_pages,
                    "8.7": _attack_erasure_pages,
                    "8.8": _attack_validation_pages,
                    "8.9": _attack_minimum_cut_pages,
                }.get(item_id, _attack_inventory_pages)
                return handler(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                    identity=identity,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.inventory.withheld", language))
            except (OSError, ValueError, KeyError, TypeError):
                return _wrapped(source, engine_text("data.inventory.unavailable", language))
        if item_id == "7.5" and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, policy, family)
                ):
                    return _wrapped(source, engine_text("data.routes.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _store_access_routes_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                    identity=identity,
                    route=route,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.routes.withheld", language))
            except (LogbookError, OSError, ValueError):
                return _wrapped(source, engine_text("data.routes.unavailable", language))
        if route is not None:
            return _wrapped(
                source, engine_text("data.routes.filter_only", audit_language(root / slug))
            )
        if item_id == "7.11":
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (topic, vpc, role, runtime, severity, exposure, policy, family)
                ):
                    return _wrapped(source, engine_text("data.sharing.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _shared_account_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                    identity=identity,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.sharing.withheld", language))
            except (LogbookError, OSError, ValueError):
                return _wrapped(source, engine_text("data.sharing.unavailable", language))
        if item_id == "7.4":
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (topic, vpc, role, runtime, severity, exposure, policy, family)
                ):
                    return _wrapped(source, engine_text("data.key_policies.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _key_policy_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                    identity=identity,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.key_policies.withheld", language))
            except (LogbookError, OSError, ValueError):
                return _wrapped(source, engine_text("data.key_policies.unavailable", language))
        if item_id == credentials.ITEM:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resources,
                    )
                ):
                    return _wrapped(source, engine_text("data.credentials.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _credential_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.credentials.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.credentials.unavailable", language))
        if item_id == managed.ITEM and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, identity, policy, family)
                ):
                    return _wrapped(source, engine_text("data.secrets.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _managed_secrets_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.secrets.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.secrets.unavailable", language))
        if item_id == "7.3" and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, identity, policy, family)
                ):
                    return _wrapped(source, engine_text("data.keys.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _key_inventory_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.keys.withheld", language))
            except (LogbookError, OSError, ValueError):
                return _wrapped(source, engine_text("data.keys.unavailable", language))
        if item_id == "7.9" and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, identity, policy, family)
                ):
                    return _wrapped(source, engine_text("data.recovery.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _recovery_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.recovery.withheld", language))
            except (OSError, ValueError):
                return _wrapped(source, engine_text("data.recovery.unavailable", language))
        if item_id in (protection.ITEM, trail_retention.ITEM):
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resource_type,
                    )
                ):
                    return _wrapped(
                        source, engine_text("data.protection.filters_unsupported", language)
                    )
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                builder = (
                    _protection_pages if item_id == protection.ITEM else _trail_retention_pages
                )
                return builder(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.trails.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.trails.unavailable", language))
        if item_id in log_sources.ITEMS:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resources,
                    )
                ) or (item_id == log_sources.ITEM_CENTRAL and resource_type is not None):
                    return _wrapped(source, engine_text("logsrc.filters_only", language))
                if resource_type is not None and (
                    item_id != log_sources.ITEM_SOURCES or resource_type not in log_sources.FAMILIES
                ):
                    return _wrapped(source, engine_text("logsrc.resource_type.invalid", language))
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                return _logsrc_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("logsrc.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("logsrc.unavailable", language))
        if item_id in trail_log.ITEMS:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resource_type,
                    )
                ):
                    return _wrapped(
                        source, engine_text("data.trails.filters_unsupported", language)
                    )
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                return _trail_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resources=resources,
                    exclusions=item_id == trail_log.ITEM_EXCLUSIONS,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.trails.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.trails.unavailable", language))
        if item_id == retention.ITEM:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                    )
                ):
                    return _wrapped(source, engine_text("data.retention.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _retention_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.retention.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.retention.unavailable", language))
        if item_id in _DETECTION_TYPES:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if topic is not None or any(
                    value is not None
                    for value in (
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resources,
                    )
                ):
                    return _wrapped(source, engine_text("detection.filters_only", language))
                if resource_type is not None and resource_type not in _DETECTION_TYPES[item_id]:
                    return _wrapped(
                        source, engine_text("detection.resource_type.invalid", language)
                    )
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                return _detection_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("detection.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("detection.unavailable", language))
        if item_id == "9.13":
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resources,
                    )
                ):
                    return _wrapped(source, engine_text("alert.filters_only", language))
                if resource_type is not None and resource_type not in (
                    "db-instance",
                    "db-cluster",
                    "db-parameter-group",
                    "db-security-group",
                    "db-snapshot",
                    "db-cluster-snapshot",
                    "other",
                    "directory",
                ):
                    return _wrapped(
                        source, engine_text("service_event.resource_type.invalid", language)
                    )
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                return _service_event_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("service_event.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("service_event.unavailable", language))
        if item_id in _ALERT_ITEMS:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                        resources,
                    )
                ) or (item_id == alert_chain.ITEM_LEAD and region is not None):
                    return _wrapped(source, engine_text("alert.filters_only", language))
                if resource_type is not None and item_id != alert_chain.ITEM_ALARMS:
                    return _wrapped(source, engine_text("alert.resource_type.invalid", language))
                if resource_type is not None and resource_type not in alert_chain.FAMILIES:
                    return _wrapped(source, engine_text("alert.resource_type.invalid", language))
                item = next(
                    candidate for candidate in get_phase("phase-9").items if candidate.id == item_id
                )
                return _alert_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("alert.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("alert.unavailable", language))
        if item_id == discovery.DISCOVERY_ITEM:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                    )
                ):
                    return _wrapped(source, engine_text("data.macie.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _discovery_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.macie.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.macie.unavailable", language))
        if item_id == discovery.MISPLACED_ITEM:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (
                        topic,
                        vpc,
                        role,
                        runtime,
                        severity,
                        exposure,
                        identity,
                        policy,
                        family,
                    )
                ):
                    return _wrapped(source, engine_text("data.misplaced.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _misplaced_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.misplaced.withheld", language))
            except (LogbookError, OSError, ValueError, RecursionError):
                return _wrapped(source, engine_text("data.misplaced.unavailable", language))
        if page < 1 and item_id in (REST, TRANSIT) and topic is None:
            return _wrapped(
                source, engine_text("data.encryption.page_start", audit_language(root / slug))
            )
        if page < 1:
            return _wrapped(source, "Page out of range; numbering starts at 1.")
        if item_id in (REST, TRANSIT) and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, identity, policy, family)
                ):
                    return _wrapped(source, engine_text("data.encryption.filters", language))
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == item_id
                )
                return _store_encryption_pages(
                    project_dir(slug, base=root),
                    item,
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.encryption.withheld", language))
            except (OSError, ValueError):
                return _wrapped(source, engine_text("data.encryption.unavailable", language))
        if item_id == "7.1" and topic is None:
            language = "en"
            try:
                project = load_project(slug, base=root)
                language = resolve_project_language(project.language)
                if any(
                    value is not None
                    for value in (vpc, role, runtime, severity, exposure, identity, policy, family)
                ):
                    return _wrapped(source, engine_text("data.inventory.filters", language))
                return _data_store_inventory_pages(
                    project_dir(slug, base=root),
                    get_phase("phase-7").items[0],
                    project,
                    page,
                    region=region,
                    resource_type=resource_type,
                    resources=resources,
                )
            except (CredentialLeakError, PrivacyLeakError):
                return _wrapped(source, engine_text("data.inventory.withheld", language))
            except (OSError, ValueError):
                return _wrapped(source, engine_text("data.inventory.unavailable", language))
        if item_id == "9.10":
            project = load_project(slug, base=root)
            if any(
                value is not None
                for value in (
                    vpc,
                    role,
                    runtime,
                    severity,
                    exposure,
                    identity,
                    policy,
                    family,
                    resource_type,
                    topic,
                )
            ):
                return _wrapped(source, engine_text("attack.detect.filters", project.language))
            return _attack_detectability_pages(
                project_dir(slug, base=root),
                get_phase("phase-9").items[9],
                project,
                page,
                region=region,
                resources=resources,
            )
        filters = None
        code_change_item = item_id == "6.4" and topic is None
        if code_change_item and (identity_kind is not None or administrative_only):
            return _wrapped(
                source,
                "Identity kind and administrative filters are only supported on Permissions items.",
            )
        if not code_change_item and (
            any(value is not None for value in (identity, policy, family, identity_kind))
            or administrative_only
        ):
            if family is not None and item_id not in FAMILIES:
                return _wrapped(source, "Family filters are only supported on items 5.9 and 5.10.")
            if item_id not in FILTER_ITEMS or topic is not None:
                return _wrapped(
                    source, "Filters are only supported on items 5.1–5.4, 5.9 and 5.10."
                )
            if administrative_only and item_id != "5.1":
                return _wrapped(source, "administrative_only is only supported on item 5.1.")
            filters = {
                "identity": identity,
                "policy": policy,
                "family": family,
                "identity_kind": identity_kind,
                "administrative_only": administrative_only,
            }
        if (
            (region is not None or vpc is not None)
            and (item_id not in ("1.3", "1.4", "1.9") or topic is not None)
            and (item_id != "6.11" or topic is not None)
            and (
                item_id not in ("6.1", "6.2", "6.3", "6.4", "6.5", "6.6", "6.7", "6.8", "6.9")
                and item_id != "6.10"
                or topic is not None
            )
            and (
                (
                    item_id not in SEGMENTATION_ITEMS
                    and (item_id not in EXPOSURE_ITEMS or vpc is not None)
                )
                or topic is not None
            )
        ):
            if item_id in EXPOSURE_ITEMS:
                return _wrapped(source, "Only region filters are supported on phase 2 facts.")
            return _wrapped(source, "Region and VPC filters are only supported on items 3.1–3.8.")
        if topic is not None:
            if item_id is not None:
                return _phase_output("Please specify either an item or a topic.", source=source)
            item_id = _TOPIC_ITEMS.get(topic.strip().lower())
            if item_id is None:
                return _phase_output(
                    f"Unknown topic; choose {', '.join(_TOPIC_ITEMS)}.", source=source
                )
        try:
            project = load_project(slug, base=root)
            if role is not None and item_id != "6.3":
                return _wrapped(source, engine_text("compute.roles.filter_only", project.language))
            if runtime is not None and item_id != "6.2":
                return _wrapped(
                    source, engine_text("compute.runtime.filter_only", project.language)
                )
            if resource_type is not None and item_id not in ("6.7", "6.8", "1.3", "1.4", "1.9"):
                return _wrapped(source, engine_text("compute.scan.filter_only", project.language))
            if severity is not None and item_id != "6.8":
                return _wrapped(source, engine_text("compute.vulns.filter_only", project.language))
            if exposure is not None and item_id != "6.8":
                return _wrapped(
                    source, engine_text("compute.vulns.exposure.filter_only", project.language)
                )
            if item_id == "6.7" and (resources is not None or vpc is not None):
                return _wrapped(source, engine_text("compute.scan.filters", project.language))
            if item_id == "6.8" and (resources is not None or vpc is not None):
                return _wrapped(source, engine_text("compute.vulns.filters", project.language))
            if resources is not None and item_id == "6.3":
                return _wrapped(source, engine_text("compute.roles.filter_other", project.language))
            if code_change_item and any(value is not None for value in (vpc, policy, family)):
                return _wrapped(
                    source, engine_text("compute.change.filter_other", project.language)
                )
            if item_id == "6.5" and vpc is not None:
                return _wrapped(
                    source, engine_text("compute.metadata.filter_other", project.language)
                )
            if item_id == "6.6" and vpc is not None:
                return _wrapped(
                    source, engine_text("compute.images.filter_other", project.language)
                )
            if item_id == "6.9" and vpc is not None:
                return _wrapped(source, engine_text("compute.containers.filters", project.language))
            if item_id == "6.10" and vpc is not None:
                return _wrapped(source, engine_text("compute.deployment.filters", project.language))
            if item_id == "6.11" and vpc is not None:
                return _wrapped(source, engine_text("compute.access.filters", project.language))
            if resources is not None and item_id not in (
                "6.11",
                "3.5",
                "6.1",
                "6.2",
                "6.4",
                "6.5",
                "6.6",
                "6.9",
                "6.10",
            ):
                return _wrapped(
                    source, engine_text("segmentation.sensitive.only", project.language)
                )
            phase_id = (
                project.active_phase if item_id is None else f"phase-{item_id.partition('.')[0]}"
            )
            if phase_id is None:
                return _phase_output("No active phase.", source=source)
            phase = get_phase(phase_id)
            item = next((candidate for candidate in phase.items if candidate.id == item_id), None)
            if item_id is not None and item is None:
                return _phase_output("Unknown item.", source=source)
            directory = project_dir(slug, base=root)
            if item is not None and item.id == "1.3" and region is None and resource_type is None:
                logbook = read_logbook(directory)
                if not detail or recorded_region_scope(logbook) is not None:
                    return _region_scope_pages(directory, item, project, page, logbook)
            _COMPUTE_SCOPE_ROW.set(None)
            if phase.id == "phase-2":
                snapshot = (
                    current_snapshot(directory)
                    if item is None or item.id in EXPOSURE_ITEMS
                    else None
                )
                return _exposure_pages(
                    directory, phase, item, snapshot, page, project, region=region
                )
            if phase.id == "phase-3":
                snapshot = (
                    current_snapshot(directory)
                    if item is None or item.id in SEGMENTATION_ITEMS
                    else None
                )
                return _segmentation_pages(
                    directory,
                    phase,
                    item,
                    snapshot,
                    page,
                    project,
                    region=region,
                    vpc=vpc,
                    resources=resources,
                )
            if phase.id == "phase-6":
                _COMPUTE_SCOPE_ROW.set(_compute_inventory_scope_row(directory, project))
                inventory_item = item or phase.items[0]
                if any(INSTANCE_ACCESS_FACT in ref.facts for ref in inventory_item.evidence):
                    return _instance_access_pages(
                        directory, inventory_item, project, page, region=region, resources=resources
                    )
                if any(INSTANCE_METADATA_FACT in ref.facts for ref in inventory_item.evidence):
                    return _instance_metadata_pages(
                        directory, inventory_item, project, page, region=region, resources=resources
                    )
                if any(IMAGES_AND_PATCHES_FACT in ref.facts for ref in inventory_item.evidence):
                    return _images_and_patches_pages(
                        directory, inventory_item, project, page, region=region, resources=resources
                    )
                if any(SCAN_COVERAGE_FACT in ref.facts for ref in inventory_item.evidence):
                    return _scan_coverage_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        resource_type=resource_type,
                    )
                if any(CONTAINERS_FACT in ref.facts for ref in inventory_item.evidence):
                    return _container_pages(
                        directory, inventory_item, project, page, region=region, resources=resources
                    )
                if any(DEPLOYMENT_CHAIN_FACT in ref.facts for ref in inventory_item.evidence):
                    return _deployment_chain_pages(
                        directory, inventory_item, project, page, region=region, resources=resources
                    )
                if any(VULNERABILITIES_FACT in ref.facts for ref in inventory_item.evidence):
                    return _known_vulnerabilities_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        severity=severity,
                        resource_type=resource_type,
                        exposure=exposure,
                    )
                if any(WORKLOAD_CODE_CHANGES_FACT in ref.facts for ref in inventory_item.evidence):
                    return _workload_code_change_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        identity=identity,
                        resources=resources,
                    )
                if any(WORKLOAD_ROLE_SHARING_FACT in ref.facts for ref in inventory_item.evidence):
                    return _workload_role_sharing_pages(
                        directory, inventory_item, project, page, region=region, role=role, vpc=vpc
                    )
                if any(RUNTIME_INVENTORY_FACT in ref.facts for ref in inventory_item.evidence):
                    return _runtime_inventory_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        runtime=runtime,
                        vpc=vpc,
                        resources=resources,
                    )
                if any(WORKLOAD_INVENTORY_FACT in ref.facts for ref in inventory_item.evidence):
                    return _workload_inventory_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        resources=resources,
                        vpc=vpc,
                    )
            if phase.id == "phase-7":
                inventory_item = item or phase.items[0]
                if not inventory_item.evidence:
                    language = resolve_project_language(project.language)
                    title = get_item_title(inventory_item.id, language)
                    return _render_item_page(
                        inventory_item,
                        [
                            [
                                _phase7_scope_row(directory, project, language),
                                _FactRow(engine_text("data.no_derived_facts", language)),
                            ]
                        ],
                        page,
                        project.account_id,
                        heading=f"{inventory_item.id} | {title}",
                        language=language,
                    )
                if any(DATA_STORE_INVENTORY_FACT in ref.facts for ref in inventory_item.evidence):
                    return _data_store_inventory_pages(
                        directory,
                        inventory_item,
                        project,
                        page,
                        region=region,
                        resource_type=resource_type,
                        resources=resources,
                    )
            identity_item = phase.id == "phase-1" and item_id == "1.1"
            if item is not None and identity_item:
                rows: list[_FactRow] = []
                recorded = resolve_audit_identity(directory, project)
                if recorded:
                    # This logbook fact can cite an older snapshot or a saved STS read.
                    # Do not attach unrelated evidence from the current snapshot.
                    arn = _bounded(_safe_text(recorded.arn), 1024)
                    rows.append(
                        _FactRow(
                            f"Audit identity: {arn} — {recorded.verification} ({recorded.source}).",
                            f"\n{recorded.token}",
                        )
                    )
                # The collecting caller is always cited from the sealed manifest of the latest
                # full snapshot, even when item 1.1 was never treated or treated differently.
                if collecting := collecting_identity(directory, project):
                    arn = _bounded(_safe_text(collecting.arn), 1024)
                    if not recorded:
                        rows.append(_FactRow(NO_RECORDED_IDENTITY))
                        relation = "Not yet recorded as the audit identity."
                    elif collecting.arn == recorded.arn:
                        relation = "Same as the recorded audit identity."
                    else:
                        relation = "Differs from the recorded audit identity."
                    rows.append(
                        _FactRow(
                            f"Collecting identity (sealed manifest): {arn}, account "
                            f"{collecting.account_id}. {relation}",
                            f"\n{collecting.token}",
                        )
                    )
                if rows:
                    return _paginated_item_facts(item, tuple(rows), page, project.account_id)
            if item is not None and any(WORKLOAD_ROLES_FACT in ref.facts for ref in item.evidence):
                # This fact uses exact inventory linkage and separately verified global sources.
                return _paginated_item_facts(
                    item, _workload_role_rows(directory, phase, project), page, project.account_id
                )
            unverified_sources = frozenset()
            if item_id in ("5.9", "5.10"):
                view, unverified_sources = _security_control_view(directory, project)
            else:
                view = current_snapshot(directory)
            if view is None:
                if not identity_item:
                    return _phase_output(
                        "No current snapshot; evidence not collected.", source=source
                    )
                view = SnapshotView({})
            verified_scope_sources = frozenset()
            if phase.id == "phase-4" and item_id in (None, "4.2", "4.7", "4.8"):
                view, unverified_sources = _verified_fact_view(
                    directory, view, CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS
                )
                verified_scope_sources = _verified_trust_scope(directory, view, project)
            if phase.id == "phase-5":
                if item_id == "5.2":
                    _verify_policy_assignment_sources(directory, view)
                elif item_id == "5.1":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
                    )
                elif item_id == "5.3":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, BROAD_PERMISSIONS_EVIDENCE_KEYS
                    )
                elif item_id == "5.4":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, PERMISSIONS_LIMITS_EVIDENCE_KEYS
                    )
                elif item_id == "5.5":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, ROLE_TRUST_EVIDENCE_KEYS
                    )
                elif item_id == "5.6":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS
                    )
                elif item_id == "5.8":
                    view, unverified_sources = _verified_fact_view(
                        directory, view, PERMISSIONS_LIMITS_EVIDENCE_KEYS
                    )
                elif item_id is None:
                    view, unverified_sources = _verified_fact_view(
                        directory,
                        view,
                        (
                            *ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS,
                            *POLICY_ASSIGNMENT_EVIDENCE_KEYS,
                            *BROAD_PERMISSIONS_EVIDENCE_KEYS,
                            *PERMISSIONS_LIMITS_EVIDENCE_KEYS,
                            *ROLE_TRUST_EVIDENCE_KEYS,
                            *CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS,
                        ),
                    )
                if item_id in (None, "5.6"):
                    verified_scope_sources = _verified_trust_scope(directory, view, project)
            if (
                item_id in ("1.3", "1.4", "1.9")
                and item is not None
                and (region is not None or resource_type is not None)
            ):
                return _inventory_item_pages(
                    item, view, project, page, region=region, resource_type=resource_type
                )
            tables = tables_for_point(item_id, view, project.regions)
            if item is not None and not tables:
                audit_identity = (
                    _audit_identity(directory, project)
                    if any(
                        name in (IDENTITIES_FACT, EXTERNAL_ACCESS_FACT)
                        for ref in item.evidence
                        for name in ref.facts
                    )
                    else None
                )
                return _item_facts_output(
                    item,
                    phase,
                    view,
                    page,
                    project,
                    audit_identity,
                    unverified_sources,
                    verified_scope_sources,
                    trail_sources=_trail_sources(directory, project) if item_id == "5.9" else None,
                    filters=filters,
                    data_access=_data_access_sources(directory, project)
                    if item_id == "5.10"
                    else None,
                    ecs_control=_ecs_control_role_rows(directory, project)
                    if item_id == "5.9" and filters is None
                    else None,
                    withhold=_withholds_names(phase, detail=detail),
                    name_notice=_name_detail_notice(
                        phase, resolve_project_language(project.language), detail=detail
                    ),
                )
            if page != 1 and (item_id not in ("1.3", "1.4", "1.9") or not tables):
                return _wrapped(source, "Page out of range; choose page 1.")
            if tables:
                rendered = [_render_table(table) for table in tables]
                if item_id in ("1.4", "1.5") and project.language == "es":
                    english = engine_text(f"inventory.count_basis.{item_id}", "en")
                    spanish = engine_text(f"inventory.count_basis.{item_id}", "es")
                    rendered = [
                        (body.replace(english, spanish), tokens) for body, tokens in rendered
                    ]
                extra_origins = []
                extra = ""
                if item_id in ("1.4", "1.5"):
                    regions, inventory = current_account_inventory_sources(
                        directory,
                        account_id=project.account_id,
                        partition=project.partition,
                        global_keys=(),
                        regional_keys=("inventory/ec2_vpcs",),
                    )
                    confirmed = set(
                        current_full_capture_regions(
                            directory, account_id=project.account_id, partition=project.partition
                        )
                    )
                    outside = [
                        inventory["inventory/ec2_vpcs", r] for r in regions if r not in confirmed
                    ]
                    defaults = []
                    for source_row in outside:
                        if source_row.status != "collected" or source_row.entry is None:
                            continue
                        data = source_row.entry.data
                        rows = data.get("resources", ()) if isinstance(data, Mapping) else ()
                        if any(row.get("IsDefault") is True for row in rows):
                            defaults.append(source_row)
                    if outside:
                        extra = engine_text(
                            "inventory.default_outside",
                            project.language,
                            count=len(defaults),
                            regions=len(outside),
                        )
                        extra_origins = [
                            Origin(row.snapshot, "inventory/ec2_vpcs", row.region)
                            for row in outside
                            if row.snapshot and row.entry is not None
                        ]
                        extra += _citation_footer(extra_origins)
                if item_id in ("1.3", "1.4", "1.9") and item is not None:
                    body = "\n\n".join(([extra] if extra else []) + [text for text, _ in rendered])
                    footer = _citation_footer(
                        (
                            *extra_origins,
                            *(
                                origin
                                for table in tables
                                for row in table.rows
                                for origin in row.origins
                            ),
                        )
                    )
                    if len(_safe_text(body, account_id=project.account_id)) + len(footer) >= (
                        _PHASE_PAYLOAD_LIMIT - len(_TRUNCATED)
                    ):
                        return _inventory_item_pages(
                            item, view, project, page, region=None, resource_type=None
                        )
                if page != 1:
                    return _wrapped(source, "Page out of range; choose page 1.")
                return _phase_output(
                    "\n\n".join(([extra] if extra else []) + [body for body, _ in rendered]),
                    emitted=frozenset(token for _, emitted in rendered for token in emitted)
                    | frozenset(match[0] for match in _EVIDENCE_REFERENCE.finditer(extra)),
                    source=source,
                    account_id=project.account_id,
                    origins=(
                        origin for table in tables for row in table.rows for origin in row.origins
                    )
                    if not extra_origins
                    else (
                        *extra_origins,
                        *(
                            origin
                            for table in tables
                            for row in table.rows
                            for origin in row.origins
                        ),
                    ),
                )
            identity = _audit_identity(directory, project) if phase.id == "phase-4" else None
            facts = fact_summaries(
                phase,
                view,
                audit_identity=identity,
                account_id=project.account_id,
                unverified_sources=unverified_sources,
                partition=project.partition,
                verified_scope_sources=verified_scope_sources,
            )
            # Detailed policy statements can fill the phase summary's output budget.
            # Keep assignment and limit summaries first; read detailed facts by item for pages.
            for detailed in (
                BROAD_PERMISSIONS_FACT,
                ADMINISTRATIVE_PERMISSIONS_FACT,
                ROLE_TRUST_FACT,
                CROSS_ACCOUNT_TRUST_FACT,
                PRIVILEGE_CHANGE_FACT,
                SECURITY_CONTROL_PERMISSIONS_FACT,
            ):
                if detailed in facts:
                    facts[detailed] = facts.pop(detailed)
            available = {
                name: value for name, value in facts.items() if value.get("available") is not False
            }
            withhold = _withholds_names(phase, detail=detail)
            if withhold:
                # One placeholder per name across all facts, so the answer keeps identities aligned.
                facts = _withhold_names(facts, _saved_phase_names(view, phase.id))
            payload = {_fact_label(name): value for name, value in facts.items()}
            notice = _name_detail_notice(
                phase, resolve_project_language(project.language), detail=detail
            )
            if notice is not None:
                payload["name_disclosure"] = notice
            text, emitted = _fact_json(payload)
            return _phase_output(
                text,
                source=source,
                account_id=project.account_id,
                origins=_fact_origins(view, available),
                emitted=emitted,
            )
        except CatalogError as exc:
            return _phase_output(str(exc), source=source)
        except (CredentialLeakError, PrivacyLeakError):
            return _wrapped(source, "Phase data withheld by the privacy gate.")
        except (OSError, ValueError):
            return _phase_output("Snapshot or facts unavailable; evidence unknown.", source=source)

    @server.tool(structured_output=False)
    def evidence_index(service: str | None = None, region: str | None = None, page: int = 1) -> str:
        """List current evidence keys with regional collection status, in pages starting at 1.

        Filter by key namespace (e.g. ec2 or inventory) and/or region (including global).
        """
        if page < 1:
            return _wrapped(_INDEX_SOURCE, "Page out of range; numbering starts at 1.")
        try:
            view = current_snapshot(project_dir(slug, base=root))
            if view is None:
                return _wrapped(_INDEX_SOURCE, "No current snapshot; evidence not collected.")
            namespace = None if service is None else service.strip().lower()
            where = None if region is None else region.strip().lower()
            pages = _index_pages(_index_rows(view, namespace, where))
            if not pages:
                return _wrapped(_INDEX_SOURCE, "No evidence matches in the current snapshot.")
            if page > len(pages):
                return _wrapped(_INDEX_SOURCE, f"Page out of range; choose 1 to {len(pages)}.")
            block = _wrapped(_INDEX_SOURCE, pages[page - 1])
            return f"Page {page} of {len(pages)}\n{block}"
        except (CredentialLeakError, PrivacyLeakError):
            return _wrapped(_INDEX_SOURCE, "Evidence index withheld by the privacy gate.")
        except (OSError, ValueError):
            return _wrapped(_INDEX_SOURCE, "Evidence index unavailable; coverage is unknown.")

    @server.tool(structured_output=False)
    @_long_read_notice(slug, root)
    def read_evidence(
        key: str | None = None,
        region: str | None = None,
        path: str | None = None,
        fact: str | None = None,
        page: int = 1,
        detail: bool = False,
    ) -> str:
        """Read one key and region, artefact path, or catalog fact in bounded pages.

        Phase 4 identity evidence (keys, artefacts) and facts of phases 1 to 5 withhold names
        unless detail=true is passed, as in phase_facts; the response then says that detail was
        requested.
        """
        if page < 1:
            if fact == sharing.FACT:
                return _wrapped(
                    _EVIDENCE_SOURCE,
                    engine_text("data.encryption.page_start", audit_language(root / slug)),
                )
            if fact == kms_policy.FACT:
                return _wrapped(
                    _EVIDENCE_SOURCE,
                    engine_text("data.encryption.page_start", audit_language(root / slug)),
                )
            return _wrapped(_EVIDENCE_SOURCE, "Page out of range; numbering starts at 1.")
        if fact is not None and any(value is not None for value in (key, region, path)):
            return _wrapped(
                _EVIDENCE_SOURCE, "Please specify exactly one of key and region, path, or fact."
            )
        try:
            project = load_project(slug, base=root)
            directory = project_dir(slug, base=root)
            if path is not None:
                from drystone.privacy.account_aliases import resolve_citation_input

                path = resolve_citation_input(path, directory)
            if key == MANIFEST_KEY and region == "global" and path is None and fact is None:
                snapshot_view = current_snapshot(directory)
                summary = (
                    snapshot_view.get(("iam/account_summary", "global")) if snapshot_view else None
                )
                if summary is None:
                    return _wrapped(_EVIDENCE_SOURCE, "No current identity snapshot manifest.")
                citation = SnapshotCitation(snapshot=summary[1], key=MANIFEST_KEY, region="global")
                if not check_citation(directory, citation).exists:
                    return _wrapped(_EVIDENCE_SOURCE, "Snapshot manifest unavailable or invalid.")
                return _evidence_page(
                    read_citation_text(directory, citation),
                    page,
                    _citation_footer((Origin(citation.snapshot, citation.key, citation.region),)),
                )
            unverified_sources = frozenset()
            if fact == sharing.FACT and project.active_phase == "phase-7":
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == "7.11"
                )
                return _shared_account_pages(directory, item, project, page)
            if fact == kms_policy.FACT and project.active_phase == "phase-7":
                item = next(
                    candidate for candidate in get_phase("phase-7").items if candidate.id == "7.4"
                )
                return _key_policy_pages(
                    directory,
                    item,
                    project,
                    page,
                    region=None,
                    resource_type=None,
                    resources=None,
                    identity=None,
                )
            if (
                fact in (SECURITY_CONTROL_PERMISSIONS_FACT, DATA_ACCESS_PERMISSIONS_FACT)
                and project.active_phase == "phase-5"
            ):
                view, unverified_sources = _security_control_view(directory, project)
            else:
                view = current_snapshot(directory) if path is None else SnapshotView({})
            origins: Iterable[Origin] = ()
            emitted = frozenset()
            lead: str | None = None
            if fact is not None:
                # Derived facts are limited to those declared in the active phase.
                if project.active_phase is None:
                    return _wrapped(_EVIDENCE_SOURCE, "No active phase for this fact.")
                if view is None:
                    return _wrapped(
                        _EVIDENCE_SOURCE, "No current snapshot; evidence not collected."
                    )
                if project.active_phase == "phase-2" and fact in EXPOSURE_SOURCES:
                    phase = get_phase(project.active_phase)
                    item = next(item for item in phase.items if EXPOSURE_ITEMS.get(item.id) == fact)
                    return _exposure_pages(directory, phase, item, view, page, project)
                if project.active_phase == "phase-3" and fact in SEGMENTATION_SOURCES:
                    phase = get_phase(project.active_phase)
                    item = next(
                        item for item in phase.items if SEGMENTATION_ITEMS.get(item.id) == fact
                    )
                    return _segmentation_pages(directory, phase, item, view, page, project)
                identity = (
                    _audit_identity(directory, project)
                    if fact in (IDENTITIES_FACT, EXTERNAL_ACCESS_FACT)
                    else None
                )
                verified_scope_sources = frozenset()
                if project.active_phase == "phase-4" and fact in (
                    IDENTITIES_FACT,
                    EXTERNAL_ACCESS_FACT,
                ):
                    view, unverified_sources = _verified_fact_view(
                        directory, view, CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS
                    )
                    verified_scope_sources = _verified_trust_scope(directory, view, project)
                if project.active_phase == "phase-5":
                    if fact == POLICY_ASSIGNMENTS_FACT:
                        _verify_policy_assignment_sources(directory, view)
                    elif fact == PRIVILEGE_CHANGE_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, PERMISSIONS_LIMITS_EVIDENCE_KEYS
                        )
                    elif fact == ADMINISTRATIVE_PERMISSIONS_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, ADMINISTRATIVE_PERMISSIONS_EVIDENCE_KEYS
                        )
                    elif fact == BROAD_PERMISSIONS_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, BROAD_PERMISSIONS_EVIDENCE_KEYS
                        )
                    elif fact == PERMISSIONS_LIMITS_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, PERMISSIONS_LIMITS_EVIDENCE_KEYS
                        )
                    elif fact == ROLE_TRUST_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, ROLE_TRUST_EVIDENCE_KEYS
                        )
                    elif fact == CROSS_ACCOUNT_TRUST_FACT:
                        view, unverified_sources = _verified_fact_view(
                            directory, view, CROSS_ACCOUNT_TRUST_EVIDENCE_KEYS
                        )
                        verified_scope_sources = _verified_trust_scope(directory, view, project)
                result = run_fact(
                    fact,
                    get_phase(project.active_phase),
                    view,
                    audit_identity=identity,
                    account_id=project.account_id,
                    unverified_sources=unverified_sources,
                    partition=project.partition,
                    verified_scope_sources=verified_scope_sources,
                    trail_sources=(
                        _trail_sources(directory, project)
                        if fact == SECURITY_CONTROL_PERMISSIONS_FACT
                        else None
                    ),
                    **(
                        _data_access_sources(directory, project)
                        if fact == DATA_ACCESS_PERMISSIONS_FACT
                        and project.active_phase == "phase-5"
                        else {}
                    ),
                )
                if fact == BROAD_PERMISSIONS_FACT:
                    entries = {
                        key: entry
                        for (key, region), (entry, _) in view.items()
                        if region == "global"
                    }
                    result = _compact_broad_fact(result, project, broad_assignee_routes(entries))
                elif fact == SECURITY_CONTROL_PERMISSIONS_FACT:
                    _add_statement_index_note(result, project, "5.9")
                elif fact == DATA_ACCESS_PERMISSIONS_FACT:
                    _add_statement_index_note(result, project, "5.10")
                phase = get_phase(project.active_phase)
                notice = _name_detail_notice(
                    phase, resolve_project_language(project.language), detail=detail
                )
                if _withholds_names(phase, detail=detail):
                    result = _withhold_names(result, _saved_phase_names(view, phase.id))
                if notice is not None:
                    result = {**result, "name_disclosure": notice}
                text, emitted = _fact_json(result)
                origins = _fact_origins(view, {fact: result})
            else:
                if path is None and key is not None:
                    if view is None:
                        return _wrapped(
                            _EVIDENCE_SOURCE, "No current snapshot; evidence not collected."
                        )
                    missing = _missing_evidence_selector(view, key, region)
                    if missing is not None:
                        return _wrapped(_EVIDENCE_SOURCE, _bounded(_safe_text(missing), 1024))
                text = read_saved_evidence(
                    directory,
                    view if view is not None else SnapshotView({}),
                    EvidenceRequest(key=key, region=region, path=path),
                )
                # Name-phase keys are withheld in any phase; paths follow the active phase.
                name_phase = _key_name_phase(key) if key is not None else None
                if name_phase is None and path is not None:
                    name_phase = _active_name_phase(project)
                if name_phase is not None:
                    # Path reads carry an empty view; take the phase names from the snapshot.
                    snapshot = current_snapshot(directory)
                    names = (
                        _text_names(text)
                        | _text_names(text.replace('\\"', '"'))
                        | _saved_phase_names(snapshot, name_phase.id)
                    )
                    # The notice is a line before the evidence block, never inside it, and it is
                    # shown only when names were withheld, or returned in detail mode.
                    language = resolve_project_language(project.language)
                    if _withholds_names(name_phase, detail=detail):
                        scrubbed = _withhold_text_block(text, names)
                        if scrubbed != text:
                            text = scrubbed
                            lead = _name_detail_notice(name_phase, language, detail=False)
                    elif any(name in text for name in names if name):
                        lead = _name_detail_notice(name_phase, language, detail=True)
                if view is not None and key is not None and region is not None:
                    origins = (Origin(view[key, region][1], key, region),)
            return _evidence_page(
                text,
                page,
                _citation_footer(origins),
                # Keep the whole derived JSON pageable, including long exclusion lists.
                uncapped=fact
                in (
                    BROAD_PERMISSIONS_FACT,
                    SECURITY_CONTROL_PERMISSIONS_FACT,
                    DATA_ACCESS_PERMISSIONS_FACT,
                ),
                emitted=emitted,
                lead=lead,
            )
        except EvidenceReadError as exc:
            return _wrapped(_EVIDENCE_SOURCE, _withhold_text_block(str(exc)))
        except (CredentialLeakError, PrivacyLeakError):
            return _wrapped(_EVIDENCE_SOURCE, "Evidence withheld by the privacy gate.")
        except (FactError, CatalogError):
            return _wrapped(_EVIDENCE_SOURCE, "Fact is unknown or unavailable in the active phase.")
        except (OSError, ValueError):
            return _wrapped(_EVIDENCE_SOURCE, "Evidence unavailable; result is unknown.")
