"""Project-scoped phase and evidence tools for the audit MCP server."""

import asyncio
import json
import re
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import suppress
from dataclasses import replace
from difflib import get_close_matches
from hashlib import sha256
from itertools import chain, pairwise
from pathlib import Path
from typing import NamedTuple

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
from drystone.core.evidence import SnapshotManifest
from drystone.facts import key_inventory as kms_inventory
from drystone.facts import key_policies as kms_policy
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
    ArtefactCitation,
    Citation,
    SnapshotCitation,
    _read_regular,
    read_snapshot_entry,
)
from drystone.logbook.models import (
    Finding,
    ItemBasis,
    ItemReviewed,
    LogbookError,
    PhaseClosed,
    ProposedFinding,
    SnapshotCollected,
)
from drystone.logbook.store import LogbookView, append, append_proposals, read_logbook
from drystone.mcp.audit_identity import (
    NO_RECORDED_IDENTITY,
    AuditIdentityCitation,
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


def _safe_text(
    text: str, *, account_id: str | None = None, emitted: frozenset[str] = frozenset()
) -> str:
    # No inline citations are trusted unless the builder explicitly supplies them.
    # The account_id keyword remains for callers; the policy no longer depends on scope.
    body, restore = _shield_citations(neutralize_untrusted(text), emitted)
    return restore(mask_for_model(body))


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
    return restore(mask_for_model(untrusted_block(source, body)))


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
        if item.id in PRIMARY_ROWS and error is None:
            if item.id in FAMILIES:
                _add_statement_index_note(fact, project, item.id)
            summary = PermissionSummary(
                item.id,
                fact,
                {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            )
            if filters is not None:
                return _filtered_permission_facts(item, name, summary, view, page, project, filters)
            if item.id == "5.3":
                language = resolve_project_language(project.language)
                policies = [
                    _summarize_broad_item_policy(policy, summary.assignees, language)
                    for policy in fact["policies"]
                ]
                fact = {**_broad_item_notes(policies, project), **fact, "policies": policies}
            details = _pack_item_facts(
                item, chain(statuses, _derived_fact_rows(name, fact, view, account_id, None))
            )
            prefix = _permission_summary_pages(item, summary, name, view, statuses, details)
            return _render_item_page(item, prefix + details, page, account_id)
        if filters is not None:
            return _wrapped(_FACT_SOURCE, "Permissions facts unavailable; filters not applied.")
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


def _store_access_routes_pages(
    directory, item, project, page, *, region, resource_type, resources, identity, route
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
    details = _pack_item_facts(item, chain(rows, defaults, coverage), heading=heading)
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
    limit = _EVIDENCE_PAGE_LIMIT - 192 if compact else _EVIDENCE_PAGE_PAYLOAD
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


def _render_item_page(
    item: Item,
    pages: list[list[_FactRow]],
    page: int,
    account_id: str,
    *,
    heading: str | None = None,
    language: ProjectLanguage = "en",
) -> str:
    total = len(pages)
    if not 1 <= page <= total:
        return _wrapped(_FACT_SOURCE, engine_text("segmentation.page_range", language, total=total))
    selected = pages[page - 1]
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
        for row in fact["coverage"]:
            missing = ", ".join(row["values"]["unknown"]) or text("value.none")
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
            summaries.append(
                cited(
                    t(
                        "api.counts",
                        **{
                            key: counts.get(key, 0)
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
            summaries.append(cited(t("policy.counts", **counts)))
            for row in fact["limitations"]:
                overview.append(
                    cited(t(f"policy.{row['kind']}", region=row["region"]), row["evidence_keys"])
                )
        elif id_ == "2.10":
            summaries.append(
                cited(
                    t(
                        "edge.counts",
                        **{
                            key: counts.get(key, 0)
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


def _permission_summary_pages(item, summary, name, view, statuses, details):
    primary, sections = _permission_page_index(details, PRIMARY_ROWS[item.id])
    totals = summary.totals(range(len(summary.primary)))
    status_tokens = set(_citation_footer(_fact_origins(view, {name: summary.fact})).splitlines())
    status_lines = []
    for row in statuses:
        # The fact covers global IAM sources. Leave any anomalous regional rows to details.
        if " | global | " in row.body or row.body.endswith(" | not collected"):
            status_lines.append(row.body)
            status_tokens.update(row.footer.splitlines())
    footer = "".join(f"\n{token}" for token in sorted(status_tokens) if token)
    context = []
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
        yield _FactRow(
            f"Filtered IAM observations | Coverage (unfiltered): {summary.coverage}\n"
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
    directory: Path, phase: Phase, account_id: str, *, resume_in: ProjectLanguage | None = None
) -> str:
    view = read_logbook(directory)
    summary = summarize_phase(phase.id, view, directory)
    namespace = {"phase-2": "exposure", "phase-3": "segmentation", "phase-6": "compute"}.get(
        phase.id
    )
    if phase.id == "phase-7":
        namespace = "data"
    localized = namespace is not None
    language = audit_language(directory) if localized else "en"

    def script_field(field, label, value, *, item=None):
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
        kind = "required" if item.required else "optional"
        basis = ITEM_BASIS_LABEL[result.basis] if result.basis is not None else "-"
        title = get_item_title(item.id, language) if localized else item.title
        lines.extend(
            (
                f"{item.id} | {title} | {kind} | {result.state} | {basis}",
                script_field("question", "Question", item.question, item=item.id),
                script_field("why", "Why it matters", item.why_it_matters, item=item.id),
            )
        )
        if phase.id == "phase-4" and item.background:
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
) -> str:
    safe = _safe_text(text, emitted=emitted)
    # Defuse the entire payload before splitting so a marker cannot straddle pages.
    _, _, body_and_close = _wrapped(source, safe, emitted=emitted).partition("\n")
    body, _, _ = body_and_close.rpartition("\n")
    if not uncapped:
        body = _bounded(body, READ_EVIDENCE_CHAR_LIMIT, emitted=emitted)
    overhead = len(_wrapped(source, "")) + len(f"Page {len(body)} of {len(body)}\n")
    size = min(_EVIDENCE_PAGE_PAYLOAD, _EVIDENCE_PAGE_LIMIT - overhead - len(footer))
    if size <= 0:
        return _wrapped(source, "Evidence citations exceeded the output limit.")
    chunks = list(_citation_chunks(body, size, emitted, lines=lines)) if emitted or lines else []
    if chunks:
        total = len(chunks)
    else:
        total = max(1, (len(body) + size - 1) // size)
    if not 1 <= page <= total:
        return _wrapped(source, f"Page out of range; choose 1 to {total}.")
    start = (page - 1) * size
    chunk = chunks[page - 1] if chunks else body[start : start + size]
    block = _wrapped(source, chunk, emitted=_inline_on_page(chunk, emitted) if emitted else emitted)
    result = f"Page {page} of {total}\n{block}{footer}"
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


def register_reading_tools(server: MCPServer, slug: str, root: Path) -> None:
    """Bind reading and phase-start tools to one saved project."""
    server.middleware.insert(0, _with_refusal_notice(root / slug))
    server.middleware.append(_with_closure_phase_aliases(slug, root))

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
            status = phase_lifecycle_status(phase.id, read_logbook(directory))
            if status is PhaseStatus.closed:
                raise ProgressError(
                    f"phase {phase.id} is already started or closed. Use phase_reopen to reopen it."
                )
            updated = project.model_copy(update={"active_phase": phase.id, "active_item": None})
            credential_notice = None
            if status is PhaseStatus.in_progress:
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
                _phase_script(directory, get_phase(selected), project.account_id),
                account_id=project.account_id,
            )
        except CatalogError as exc:
            return _phase_output(str(exc))
        except (LogbookError, OSError, ProjectError):
            return _phase_output("Phase status is unavailable.")
        except (CredentialLeakError, PrivacyLeakError):
            return _phase_output("Phase data withheld by the privacy gate.")

    @server.tool(structured_output=False)
    def phase_facts(
        item_id: str | None = None,
        topic: str | None = None,
        page: int = 1,
        identity: str | None = None,
        policy: str | None = None,
        family: str | None = None,
        region: str | None = None,
        vpc: str | None = None,
        resources: list[str] | None = None,
        runtime: str | None = None,
        role: str | None = None,
        resource_type: str | None = None,
        severity: str | None = None,
        exposure: str | None = None,
        route: str | None = None,
    ) -> str:
        """Read item tables, item evidence and facts, phase facts, or a snapshot topic.

        For 5.1–5.4, 5.9 and 5.10, start at page 1 for the summary and detail page index.
        Filter saved IAM rows by exact identity name, kind/name or ARN, or policy name
        or ARN. Filter 5.9 signals by logging, detection and configuration, or network;
        filter 5.10 signals by secret reads, decryption, or data store reads. Combine
        filters to narrow the results; filtered pages start at 1.
        Other items without tables return catalog facts and evidence status starting at 1.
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
        Topics: regions, resources, network, security_services, coverage.
        """
        source = _FACT_SOURCE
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
        filters = None
        code_change_item = item_id == "6.4" and topic is None
        if not code_change_item and any(value is not None for value in (identity, policy, family)):
            if family is not None and item_id not in FAMILIES:
                return _wrapped(source, "Family filters are only supported on items 5.9 and 5.10.")
            if item_id not in PRIMARY_ROWS or topic is not None:
                return _wrapped(
                    source, "Filters are only supported on items 5.1–5.4, 5.9 and 5.10."
                )
            filters = {"identity": identity, "policy": policy, "family": family}
        if (
            (region is not None or vpc is not None)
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
            if resource_type is not None and item_id not in ("6.7", "6.8"):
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
                if recorded := resolve_audit_identity(directory, project):
                    # This logbook fact can cite an older snapshot or a saved STS read.
                    # Do not attach unrelated evidence from the current snapshot.
                    arn = _bounded(_safe_text(recorded.arn), 1024)
                    row = _FactRow(
                        f"Audit identity: {arn} — {recorded.verification} ({recorded.source}).",
                        f"\n{recorded.token}",
                    )
                    return _paginated_item_facts(item, (row,), page, project.account_id)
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
                )
            if page != 1:
                return _wrapped(source, "Page out of range; choose page 1.")
            if tables:
                rendered = [_render_table(table) for table in tables]
                return _phase_output(
                    "\n\n".join(body for body, _ in rendered),
                    emitted=frozenset(token for _, emitted in rendered for token in emitted),
                    source=source,
                    account_id=project.account_id,
                    origins=(
                        origin for table in tables for row in table.rows for origin in row.origins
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
            text, emitted = _fact_json({_fact_label(name): value for name, value in facts.items()})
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
    def read_evidence(
        key: str | None = None,
        region: str | None = None,
        path: str | None = None,
        fact: str | None = None,
        page: int = 1,
    ) -> str:
        """Read one key and region, artefact path, or catalog fact in bounded pages."""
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
            )
        except EvidenceReadError as exc:
            return _wrapped(_EVIDENCE_SOURCE, str(exc))
        except (CredentialLeakError, PrivacyLeakError):
            return _wrapped(_EVIDENCE_SOURCE, "Evidence withheld by the privacy gate.")
        except (FactError, CatalogError):
            return _wrapped(_EVIDENCE_SOURCE, "Fact is unknown or unavailable in the active phase.")
        except (OSError, ValueError):
            return _wrapped(_EVIDENCE_SOURCE, "Evidence unavailable; result is unknown.")
