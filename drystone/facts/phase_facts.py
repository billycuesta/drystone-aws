"""Derive the facts declared by a phase catalog from saved evidence."""

from collections.abc import Collection, Mapping
from typing import Any

from drystone.ai.safety import mask_credentials
from drystone.core.evidence import EvidenceEntry
from drystone.facts.exposure import SOURCE_KEYS as EXPOSURE_FACTS
from drystone.facts.exposure import exposure_fact
from drystone.facts.iam.administrative_permissions import FACT as ADMINISTRATIVE_PERMISSIONS_FACT
from drystone.facts.iam.administrative_permissions import administrative_permissions
from drystone.facts.iam.authentication import FACT as AUTHENTICATION_FACT
from drystone.facts.iam.authentication import authentication
from drystone.facts.iam.broad_permissions_fact import FACT as BROAD_PERMISSIONS_FACT
from drystone.facts.iam.broad_permissions_fact import broad_permissions
from drystone.facts.iam.credentials import credentials
from drystone.facts.iam.cross_account_trust import FACT as CROSS_ACCOUNT_TRUST_FACT
from drystone.facts.iam.cross_account_trust import _organization_context, cross_account_trust
from drystone.facts.iam.data_access_permissions import FACT as DATA_ACCESS_PERMISSIONS_FACT
from drystone.facts.iam.data_access_permissions import data_access_permissions
from drystone.facts.iam.external_access import FACT as EXTERNAL_ACCESS_FACT
from drystone.facts.iam.external_access import external_access
from drystone.facts.iam.identities import FACT as IDENTITIES_FACT
from drystone.facts.iam.identities import identities
from drystone.facts.iam.permissions_limits import FACT as PERMISSIONS_LIMITS_FACT
from drystone.facts.iam.permissions_limits import permissions_limits
from drystone.facts.iam.policy_assignments import FACT as POLICY_ASSIGNMENTS_FACT
from drystone.facts.iam.policy_assignments import policy_assignments
from drystone.facts.iam.privilege_change import FACT as PRIVILEGE_CHANGE_FACT
from drystone.facts.iam.privilege_change import privilege_change
from drystone.facts.iam.role_trust import FACT as ROLE_TRUST_FACT
from drystone.facts.iam.role_trust import role_trust
from drystone.facts.iam.root_account import root_account
from drystone.facts.iam.security_control_permissions import (
    FACT as SECURITY_CONTROL_PERMISSIONS_FACT,
)
from drystone.facts.iam.security_control_permissions import security_control_permissions
from drystone.facts.iam.trail_destinations import TrailDestinationSources, trail_destinations
from drystone.facts.iam.workload_role_context import declared_role_context
from drystone.facts.iam.workload_roles import FACT as WORKLOAD_ROLES_FACT
from drystone.facts.iam.workload_roles import SERVICE_COVERAGE, workload_roles
from drystone.facts.inventory import collected_inventory_region_entries, propose_inventory
from drystone.facts.network import build_network_map
from drystone.facts.security_services import summarize_security_services
from drystone.facts.segmentation import SOURCE_KEYS as SEGMENTATION_FACTS
from drystone.facts.segmentation import segmentation_fact
from drystone.phases.models import Phase
from drystone.project.snapshots import (
    LinkedInventoryEvidence,
    RegionalCaptureEvidence,
    SnapshotView,
)

CREDENTIALS_FACT = "drystone.facts.iam.credentials:credentials"


class FactError(ValueError):
    """A phase fact is undeclared, unsupported, or missing required evidence."""


def _fact_names(phase: Phase) -> frozenset[str]:
    return frozenset(
        fact for item in phase.items for evidence in item.evidence for fact in evidence.facts
    ) | frozenset(fact for evidence in phase.evidence for fact in evidence.facts)


def run_fact(
    name: str,
    phase: Phase,
    view: SnapshotView | Mapping,
    *,
    audit_identity: dict | None = None,
    account_id: str | None = None,
    unverified_sources: Collection[str] = (),
    partition: str | None = None,
    verified_scope_sources: Collection[str] = (),
    linked_inventory: LinkedInventoryEvidence | None = None,
    linked_ec2_inventory: LinkedInventoryEvidence | None = None,
    workload_authorization: tuple[tuple[EvidenceEntry, str], ...] = (),
    ecs_task_sources: tuple[RegionalCaptureEvidence, ...] = (),
    ecs_definition_sources: tuple[RegionalCaptureEvidence, ...] = (),
    trail_sources: TrailDestinationSources | None = None,
    data_access_sources: Mapping[str, tuple[RegionalCaptureEvidence, ...]] | None = None,
    data_access_scope_reason: str | None = None,
    regions: Collection[str] | None = None,
    region_filter: str | None = None,
    vpc_filter: str | None = None,
    resources: list[str] | None = None,
) -> Any:
    if name not in _fact_names(phase):
        raise FactError("fact is not declared by this phase catalog")
    if name in EXPOSURE_FACTS:
        return exposure_fact(name, view, regions=regions, region_filter=region_filter)
    if name in SEGMENTATION_FACTS:
        return segmentation_fact(
            name,
            view,
            regions=regions,
            region_filter=region_filter,
            vpc_filter=vpc_filter,
            resources=resources,
            account_id=account_id,
        )
    if name == WORKLOAD_ROLES_FACT:
        if linked_inventory is None or account_id is None or partition is None:
            # Do not substitute the combined view, or pack regional evidence into the phase summary.
            return {
                "service_coverage": SERVICE_COVERAGE,
                "details": "Read phase_facts for item 5.7 for regional observations and citations.",
            }
        fact = workload_roles(
            linked_inventory,
            account_id=account_id,
            partition=partition,
            ec2_inventory=linked_ec2_inventory,
            authorization=workload_authorization,
            ecs_task_sources=ecs_task_sources,
            ecs_definition_sources=ecs_definition_sources,
        )
        try:
            fact["declared_context"] = list(
                declared_role_context(
                    (group["role_arn"] for group in fact["role_groups"]),
                    {key: source for (key, region), source in view.items() if region == "global"},
                    account_id=account_id,
                    partition=partition,
                )
            )
        except (ValueError, TypeError, KeyError, IndexError, RecursionError):
            # Saved IAM documents are optional; a malformed declaration cannot erase configuration.
            fact["declared_context"] = [
                {
                    "observation": "role_context",
                    "context": "unavailable",
                    "reason": "Saved IAM declarations could not be read.",
                }
            ]
        return fact
    if name == AUTHENTICATION_FACT:
        return authentication(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
        )
    if name in (IDENTITIES_FACT, EXTERNAL_ACCESS_FACT):
        entries = {key: entry for (key, region), (entry, _) in view.items() if region == "global"}
        context, _, _ = _organization_context(
            entries, account_id, partition, verified_scope_sources, unverified_sources
        )
        manager = context.get("management_account_id")
        management_keys = tuple(context.get("management_evidence_keys", ())) if manager else ()
        if name == IDENTITIES_FACT:
            return identities(
                entries,
                audit_identity=audit_identity,
                management_account_id=manager,
                management_evidence_keys=management_keys,
            )
        return external_access(
            entries,
            audit_identity=audit_identity,
            management_account_id=manager,
            management_evidence_keys=management_keys,
        )
    if name == ROLE_TRUST_FACT:
        return role_trust(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            unverified_sources=unverified_sources,
        )
    if name == CROSS_ACCOUNT_TRUST_FACT:
        return cross_account_trust(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            partition=partition,
            verified_scope_sources=verified_scope_sources,
            unverified_sources=unverified_sources,
        )
    if name == ADMINISTRATIVE_PERMISSIONS_FACT:
        return administrative_permissions(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            unverified_sources=unverified_sources,
        )
    if name == BROAD_PERMISSIONS_FACT:
        return broad_permissions(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            unverified_sources=unverified_sources,
        )
    if name == PERMISSIONS_LIMITS_FACT:
        return permissions_limits(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            unverified_sources=unverified_sources,
        )
    if name == PRIVILEGE_CHANGE_FACT:
        return privilege_change(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            unverified_sources=unverified_sources,
        )
    if name == SECURITY_CONTROL_PERMISSIONS_FACT:
        fact = security_control_permissions(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            unverified_sources=unverified_sources,
        )
        fact["trail_destinations"] = (
            trail_destinations(trail_sources, account_id=account_id, partition=partition)
            if trail_sources is not None
            else {"details": "Read phase_facts for item 5.9 for cited trail destination coverage."}
        )
        return fact
    if name == DATA_ACCESS_PERMISSIONS_FACT:
        if data_access_sources is None:
            # Keep the phase overview bounded; regional sources are verified on item reads.
            return {"details": "Read phase_facts for item 5.10 for the cited data access review."}
        return data_access_permissions(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"},
            account_id=account_id,
            unverified_sources=unverified_sources,
            resource_sources=data_access_sources,
            resource_scope_reason=data_access_scope_reason,
        )
    if name == POLICY_ASSIGNMENTS_FACT:
        return policy_assignments(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"}
        )
    if name == CREDENTIALS_FACT:
        return credentials(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"}
        )
    if name == "drystone.facts.iam.root_account:root_account":
        return root_account(
            {key: entry for (key, region), (entry, _) in view.items() if region == "global"}
        )
    entries = tuple(value[0] for value in view.values())
    if name == "drystone.facts.network:build_network_map":
        return build_network_map(entries)
    if name == "drystone.facts.security_services:summarize_security_services":
        return summarize_security_services(entries)
    if name == "drystone.facts.inventory:propose_inventory":
        regions_entries = collected_inventory_region_entries(entries)
        enabled = next((entry for entry in regions_entries if entry.region == "global"), None)
        if enabled is None:
            enabled = next(iter(regions_entries), None)
        if enabled is None:
            raise FactError("inventory regions evidence is unavailable")
        regional = [
            entry
            for entry in entries
            if entry.key.startswith("inventory/") and entry.region != "global"
        ]
        global_entries = [
            entry
            for entry in entries
            if entry.key.startswith("inventory/")
            and entry.region == "global"
            and entry.key != "inventory/regions"
        ]
        result = propose_inventory(enabled, regional, global_entries)
        return {
            "enabled_regions": result.enabled_regions,
            "not_enabled_regions": result.not_enabled_regions,
            "active_regions": result.active_regions,
            "empty_regions": result.empty_regions,
            "incomplete_regions": result.incomplete_regions,
            "regional_counts": result.regional_counts,
            "global_counts": result.global_counts,
            "non_default_regional_counts": result.non_default_regional_counts,
        }
    raise FactError("fact is not supported")


def fact_summaries(
    phase: Phase,
    view: SnapshotView | Mapping,
    *,
    audit_identity: dict | None = None,
    account_id: str | None = None,
    unverified_sources: Collection[str] = (),
    partition: str | None = None,
    verified_scope_sources: Collection[str] = (),
) -> dict[str, Any]:
    summaries = {}
    for name in sorted(_fact_names(phase)):
        try:
            summaries[name] = run_fact(
                name,
                phase,
                view,
                audit_identity=audit_identity,
                account_id=account_id,
                unverified_sources=unverified_sources,
                partition=partition,
                verified_scope_sources=verified_scope_sources,
            )
        except Exception as exc:  # local evidence gaps are shown as unknown, not hidden
            summaries[name] = {"available": False, "reason": mask_credentials(str(exc))[0]}
    return summaries
