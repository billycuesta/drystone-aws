"""Engine-authored text, with English as the fallback for every key."""

from drystone.facts.labels import INVENTORY_LABELS

_EN = {
    "compute.access.summary": (
        "Observed: {instances} instances; {keys} EC2 key pairs; {old} old key pairs."
    ),
    "compute.access.breakdown": "Instance indicators: {counts}.",
    "compute.access.filters": (
        "Filters: region, resources (exact instance ID or EC2 key pair name)."
    ),
    "compute.access.limits": (
        "Limits: this evidence does not prove a login, effective access or keys installed in the "
        "operating system. SSM does not list stopped or terminated instances. An unreferenced "
        "name does not prove disuse. Age is measured since creation or import in EC2; at least "
        "{days} days is a review lead, not a finding."
    ),
    "compute.access.no_scope": "Limit: no matching verified full snapshot scope.",
    "compute.access.incomplete": "Limit: evidence is incomplete; see details.",
    "compute.access.inventory_unavailable": "Instance inventory unavailable",
    "compute.access.ssm_unavailable": "SSM evidence unavailable",
    "compute.access.inventory_mismatch": "SSM lists instances outside the linked inventory",
    "compute.access.keys_unavailable": "EC2 key pair inventory unavailable",
    "compute.access.key_names_incomplete": "Launch key names incomplete or not recorded",
    "compute.access.ssm_incomplete": "SSM registration or ping not verified for some instances",
    "compute.access.age_unknown": "Age not verified for some key pairs",
    "compute.access.not_applicable": (
        "Proposed not applicable for 6.11: no instances in the verified regional inventories."
    ),
    "compute.access.no_instances": "No instances in the verified inventory",
    "compute.access.no_keys": "No EC2 key pairs in the saved listing",
    "compute.access.instance": (
        "Instance | {region} | {resource} | {indicator} | SSM: {ssm} | Ping: {ping} "
        "| Launch key: {key}"
    ),
    "compute.access.key_pair": (
        "Key pair | {region} | {name} | Created or imported: {created} | Age: {age} | {usage}"
    ),
    "compute.access.ssm_only": "SSM only",
    "compute.access.key_only": "key pair only",
    "compute.access.both": "both",
    "compute.access.neither": "neither indicator",
    "compute.access.listed": "listed as managed",
    "compute.access.not_listed": "not listed",
    "compute.access.Online": "online",
    "compute.access.ConnectionLost": "connection lost",
    "compute.access.Inactive": "inactive",
    "compute.access.unknown": "unknown",
    "compute.access.none": "none",
    "compute.access.age": "{days} days",
    "compute.access.old": "old",
    "compute.access.referenced": "referenced by instance launch key name",
    "compute.access.unreferenced": "not referenced by instances",
    "compute.access.usage_unknown": "instance references unknown",
    "compute.objective": "{fallback}",
    "compute.milestone": "{fallback}",
    **{
        f"compute.script.6.{number}.{field}": "{fallback}"
        for number in range(1, 12)
        for field in ("question", "why", "background")
    },
    "compute.limits": (
        "Scope: This phase covers what runs, on what software and how it is maintained. "
        "See item 5.7 for role permissions, phase 2 for internet reachability and item 7.7 "
        "for plaintext credentials in workload configuration. Elastic Beanstalk, App Runner, "
        "Amplify, Lightsail and CloudFront Functions are not verified here.\n"
        "Limits: AWS shows the runtime or image, not the libraries or framework inside it. "
        "Without a scanning service or SSM inventory, the contents of instances and "
        "containers are not visible."
    ),
    "compute.scan.summary": (
        "Region/type pairs: {active} active, {off} not scanned or inactive, "
        "{unknown} unverified; regions with coverage gaps: {gaps}."
    ),
    "compute.scan.filters": "Filters: region, resource_type (exact Inspector resource type).",
    "compute.scan.filter_only": "Resource type filters are only supported on item 6.7.",
    "compute.scan.limits": (
        "Counts are per scan group, not unique workloads. Settings alone do not prove coverage. "
        "ECS tasks do not establish which ECR images are eligible."
    ),
    "compute.scan.registry_limit": (
        "Private ECR registry configuration does not prove coverage. ENHANCED does not imply "
        "automatic scanning; check rule frequencies and repository filters in the detail."
    ),
    "compute.scan.registry": "Private ECR registry settings | {region} | {detail}",
    "compute.scan.registry_type": "{scan_type}; rules: {count}",
    "compute.scan.registry_rule": "Rule {rule}: {frequency}; repository filter: {pattern}",
    "compute.scan.registry_unfiltered": "none",
    "compute.scan.registry_unknown": "configuration unverified",
    "compute.scan.all_disabled": "Scanning disabled in every region in the saved scope.",
    "compute.scan.region_disabled": "Scanning disabled in the selected region.",
    "compute.scan.unverified_snapshot": "No verified current full snapshot for scan coverage.",
    "compute.scan.no_rows": "No scan coverage rows match the selection.",
    "compute.scan.gap": "Coverage gap | {region} | {reason}",
    "compute.scan.missing": "coverage not collected (including older snapshots)",
    "compute.scan.failed": "coverage read failed or is incomplete or invalid",
    "compute.scan.account_unknown": "matching Inspector account status unverified",
    "compute.scan.type": (
        "Resource type | {region} | {resource_type} | {status} | setting: {configured}"
    ),
    "compute.scan.code": "Lambda code scanning: {state} | {region}",
    "compute.scan.group": (
        "Scan group | {region} | {resource_type} | {scan_type} | {status} | {reason} "
        "| count: {count}"
    ),
    "compute.scan.active": "active",
    "compute.scan.inactive": "inactive",
    "compute.scan.not_scanned": "not scanned",
    "compute.scan.unverified": "activity unverified",
    "compute.scan.conflicting": "setting conflicts with observed coverage",
    "compute.scan.state.ENABLED": "active",
    "compute.scan.state.DISABLED": "disabled",
    "compute.scan.state.ENABLING": "enabling",
    "compute.scan.state.DISABLING": "disabling",
    "compute.scan.state.SUSPENDING": "suspending",
    "compute.scan.state.SUSPENDED": "suspended",
    "compute.scan.state.unknown": "unverified",
    "compute.scan.scan.ACTIVE": "active",
    "compute.scan.scan.INACTIVE": "inactive",
    "compute.scan.scan.unknown": "status unverified",
    "compute.scan.ineligible": "No longer eligible",
    "compute.scan.finding_title": "Scanning disabled where eligible workloads exist",
    "compute.scan.finding_row": (
        "{region} | {resource_type} | Scanning disabled or inactive; "
        "potentially eligible workloads in saved inventory: {count}."
    ),
    "compute.vulns.limits_summary_one": (
        "Limits: {count} region without complete scan results; zeros below are not a clean result."
    ),
    "compute.vulns.limits_summary_many": (
        "Limits: {count} regions without complete scan results; zeros below are not a clean result."
    ),
    "compute.vulns.limits_by_kind": "By kind: {kinds}",
    "compute.vulns.summary": "Open findings by severity: {counts}.",
    "compute.vulns.filters": ("Filters: region, severity, resource_type, exposure (exact values)."),
    "compute.vulns.filter_only": "Severity filters are only supported on item 6.8.",
    "compute.vulns.exposure.filter_only": ("The exposure filter is only supported on item 6.8."),
    "compute.vulns.limit": (
        "Each finding's internet exposure is derived from the saved phase 2 evidence: exposed, "
        "no exposure shown, or unknown; unknown never means not exposed. A clean result "
        "applies only where scanning is active and coverage is complete. ECR scan counts for "
        "the latest image do not replace open Inspector findings."
    ),
    "compute.vulns.exposure_basis": (
        "Exposed resources rank first using saved phase 2 evidence; "
        "unknown never means not exposed."
    ),
    "compute.vulns.exposed_count": "Internet-exposed findings: {count}.",
    "compute.vulns.unverified_snapshot": ("No verified current full snapshot for open findings."),
    "compute.vulns.no_rows": "No open findings match the selection.",
    "compute.vulns.limitation": "Limitation | {region} | {reason}",
    "compute.vulns.reason.missing": ("open findings not collected (including older snapshots)"),
    "compute.vulns.reason.failed": "open findings read failed or is invalid",
    "compute.vulns.reason.coverage_missing": "scan coverage evidence missing",
    "compute.vulns.reason.coverage_failed": ("scan coverage read failed or is incomplete"),
    "compute.vulns.reason.coverage_account_unknown": (
        "matching Inspector account status unverified"
    ),
    "compute.vulns.reason.scanning_disabled": ("Inspector disabled; no scanning in this region"),
    "compute.vulns.reason.scanning_inactive": (
        "scanning not active for the covered resource types"
    ),
    "compute.vulns.reason.coverage_unverified": "scan activity unverified",
    "compute.vulns.reason.partial": ("partial coverage; the finding list may be incomplete"),
    "compute.vulns.row": (
        "Open finding | {region} | {severity} | {exposure} | {resource_type} | {resource_id} "
        "| {detail}"
    ),
    "compute.vulns.exposure.exposed": "exposed",
    "compute.vulns.exposure.not_shown": "no exposure shown",
    "compute.vulns.exposure.unknown": "unknown",
    "compute.vulns.severity.CRITICAL": "critical",
    "compute.vulns.severity.HIGH": "high",
    "compute.vulns.severity.MEDIUM": "medium",
    "compute.vulns.severity.LOW": "low",
    "compute.vulns.severity.INFORMATIONAL": "informational",
    "compute.vulns.severity.UNTRIAGED": "untriaged",
    "compute.vulns.none": (
        "No open findings in the saved evidence for the covered resource types."
    ),
    "compute.vulns.finding_title": "Open critical or high vulnerabilities",
    "compute.vulns.finding_row": (
        "{region} | {severity} | {exposure} | {resource_type} | {resource_id} | {detail}."
    ),
    "compute.images.summary": (
        "Summary: {images} machine images, {repos} repositories, {patches} patch records."
    ),
    "compute.images.filters": (
        "Filters: region, resources (exact AMI ID or repository name or ARN)."
    ),
    "compute.metadata.summary": (
        "Summary: {instances} instances, {versions} versions of launch templates."
    ),
    "compute.metadata.filters": (
        "Filters: region, resources (exact instance ID, template ID or name)."
    ),
    "compute.metadata.filter_other": "For 6.5 use region and resources, not vpc.",
    "compute.metadata.instance": "Effective instance",
    "compute.metadata.future": "Future instance",
    "compute.metadata.version": "Version {number} ({roles})",
    "compute.metadata.default": "default",
    "compute.metadata.latest": "latest",
    "compute.metadata.other": "other",
    "compute.metadata.unknown": "unknown",
    "compute.metadata.tokens": "Token requirement: {value}",
    "compute.metadata.endpoint": "Endpoint: {value}",
    "compute.metadata.hop_limit": "Hop limit: {value}",
    "compute.metadata.required": "required",
    "compute.metadata.optional": "optional",
    "compute.metadata.enabled": "enabled",
    "compute.metadata.disabled": "disabled",
    "compute.metadata.inventory_unavailable": "Instance inventory unavailable",
    "compute.metadata.templates_unavailable": "Launch template evidence unavailable",
    "compute.metadata.selectors_unverified": "Default or latest version not verified",
    "compute.metadata.options_incomplete": "Metadata options incomplete",
    "compute.metadata.no_scope": "No verified regional scope is available for this item.",
    "compute.metadata.no_instances": "No instances in the verified regional inventory",
    "compute.metadata.not_applicable": (
        "Proposed not applicable for 6.5: no instances in the verified regional inventories."
    ),
    "compute.metadata.finding_title": "Older metadata version allowed",
    "compute.metadata.finding_description": (
        "Saved instance settings or default/latest launch template versions make metadata "
        "tokens optional, and the endpoint is not recorded as disabled: {resources}. "
        "Template settings are not effective instance settings."
    ),
    "compute.images.filter_other": "For 6.6 use region and resources, not vpc.",
    "compute.images.image": "Machine image",
    "compute.images.instances": "{count} instances",
    "compute.images.age": "Age: {days} days",
    "compute.images.unknown_age": "Age: not available",
    "compute.images.owner": "Owner: {owner}",
    "compute.images.public": "Public: {value}",
    "compute.images.marketplace": "Marketplace: {value}",
    "compute.images.not_visible": "not visible",
    "compute.images.repository": "Repository",
    "compute.images.tag_mutability": "Tags: {mode}",
    "compute.images.scan_on_push": "Scan on push: {value}",
    "compute.images.mutable": "mutable",
    "compute.images.immutable": "immutable",
    "compute.images.mutable_with_exclusion": "mutable with exclusions",
    "compute.images.immutable_with_exclusion": "immutable with mutable exclusions",
    "compute.images.yes": "yes",
    "compute.images.no": "no",
    "compute.images.unknown": "not available",
    "compute.images.patch": "Patch status",
    "compute.images.patch.installed": "installed: {count}",
    "compute.images.patch.missing": "missing: {count}",
    "compute.images.patch.failed": "failed: {count}",
    "compute.images.patch.pending_reboot": "pending reboot: {count}",
    "compute.images.patch.security_updates": "available security updates: {count}",
    "compute.images.no_patch": (
        "Patch status is not available in saved evidence for this selection."
    ),
    "compute.images.patch_scope": (
        "Patch counts apply only to the instances named in the saved patch records."
    ),
    "compute.images.instance_inventory_unavailable": (
        "Image provenance unavailable: instance inventory not collected"
    ),
    "compute.images.image_evidence_incomplete": "Machine image evidence is incomplete",
    "compute.images.no_image_ids": "No image IDs in saved instance inventory",
    "compute.images.repository_unavailable": "Repository evidence is incomplete",
    "compute.images.regions": "{count} regions; see detail",
    "compute.images.finding_title": "Mutable image tags without scan on push",
    "compute.images.finding_description": (
        "Saved settings allow mutable image tags without scan on push: {repos}."
    ),
    "compute.change.summary": (
        "Identities with observed grants: {identities}. "
        "Workloads and repositories reviewed: {workloads}."
    ),
    "compute.change.groups": "Observed actions by group: {counts}.",
    "compute.change.filters": (
        "Filters: region, identity, resources (exact region; identity name, kind/name or ARN; "
        "workload name, ID or ARN)."
    ),
    "compute.change.filter_other": (
        "For 6.4 use region, identity or resources, not vpc, policy or family."
    ),
    "compute.change.scope": (
        "Grants are scoped to saved IAM users and roles, observed resource ARNs and the listed "
        "actions, not full AWS requests. Role-setting updates use the roles from 5.7. Session "
        "policies, RCPs, resource-only or external grants, ECR registry authorization and "
        "workload-to-image links are outside this review. A missing row does not prove no access."
    ),
    "compute.change.evaluator_limits": (
        "Evaluator limits: account globs like *2 in NotResource can falsely exclude; NotAction "
        "with Resource does not check action-to-resource applicability."
    ),
    "compute.change.limits_found": "Limits found: {limits}.",
    "compute.change.coverage_gaps": "Saved evidence coverage gaps: {total} (see detail).",
    "compute.change.repository": "ECR repository",
    "compute.change.observed": "Observed grant",
    "compute.change.unresolved": "Unresolved",
    "compute.change.restricted": "Restricted in saved policies",
    "compute.change.passed": "iam:PassRole required and satisfied",
    "compute.change.not_required": "iam:PassRole not required for this check",
    "compute.change.boundary": "Permissions boundaries",
    "compute.change.scp": "Service control policies (SCPs)",
    "compute.change.limit.boundary_unverified": "permissions boundary unresolved",
    "compute.change.limit.boundary_restricted": (
        "permissions boundary did not allow the checked request"
    ),
    "compute.change.limit.scp_unverified": "SCP applicability, coverage or decision unresolved",
    "compute.change.limit.scp_restricted": "an SCP level did not allow the checked request",
    "compute.change.limit.identity_denied": "explicit identity policy Deny on the checked request",
    "compute.change.limit.iam_unavailable": "IAM authorization details unavailable",
    "compute.change.limit.iam_partial": "incomplete IAM policy assignments or unreadable documents",
    "compute.change.limit.identity_unverified": "saved identity ARN unverified",
    "compute.change.limit.unknown_action": "policy decision unresolved",
    "compute.change.limit.pass_unverified": "required iam:PassRole unresolved",
    "compute.change.limit.pass_missing": (
        "required iam:PassRole not granted for one or more checked requests"
    ),
    "compute.change.limit.role_unverified": "role from item 5.7 unresolved for iam:PassRole",
    "compute.change.limit.layer_scope": (
        "layer ARN missing, conflicting, or outside this account and region"
        " (lambda:PublishLayerVersion is evaluated only for saved layer ARNs in this account"
        " and region; other layer publication is not attributed to a function)"
    ),
    "compute.change.limit.target_unverified": "concrete workload ARN unverified",
    "compute.change.limit.definition_unverified": "no verified task-definition ARN for ECS actions",
    "compute.change.limit.repository_policy": "repository resource policy unread or unresolved",
    "compute.change.limit.repository_boundary": (
        "repository NotPrincipal Deny with a permissions boundary is not evaluated"
    ),
    "compute.change.limit.repository_restricted": (
        "repository resource policy explicitly denied the checked request"
    ),
    "compute.change.limit.service_association": (
        "ecs:UpdateService is not evaluable per task: saved evidence keeps no service association"
    ),
    "compute.change.limit.registration_scope": (
        "saved task definition scope only; new revisions not verified"
    ),
    "compute.change.limit.command_document": (
        "instance scope only; authorization on SSM command documents not verified"
    ),
    "compute.change.limit.session_document": (
        "instance scope only; authorization on SSM session documents not verified"
    ),
    "compute.inventory.summary": "Summary: {total} workloads in the selected evidence.",
    "compute.inventory.by_type": "By type: {counts}",
    "compute.inventory.by_region": "By region: {counts}",
    "compute.inventory.by_state": "By state: {counts}",
    "compute.inventory.signals": "Dated signals (not conclusions): {counts}",
    "compute.inventory.definitions": "Listed separately, not workloads: {counts}",
    "compute.inventory.filters": "Filters: region, resources (exact ID, name or ARN).",
    "compute.inventory.limit": (
        "Task definitions are references from observed tasks. Saved evidence links neither "
        "task definitions nor launch templates to a deployment and cannot establish whether "
        "either is unused. Counts cover only saved observations; missing coverage is not zero."
    ),
    "compute.inventory.preview": "First rows (complete detail on pages 2–{total}):",
    "compute.inventory.coverage": "Evidence coverage: {kind} | {region} | {status}",
    "compute.inventory.no_snapshot": "No verified full snapshot for workload inventory.",
    "compute.inventory.no_rows": "No saved rows match the selection.",
    "compute.inventory.filter_vpc": "Use region or resources for 6.1, not a VPC filter.",
    "compute.inventory.unknown_resource": "Identifier not recorded",
    "compute.inventory.ec2": "EC2 instance",
    "compute.inventory.lambda": "Lambda function",
    "compute.inventory.task": "ECS task",
    "compute.inventory.template": "Launch template",
    "compute.inventory.definition": "Observed task definition",
    "compute.inventory.stopped_instance": "Stopped instance",
    "compute.inventory.function_modified": "Function last modified",
    "compute.inventory.empty_cluster": "Cluster with no running or pending tasks",
    "compute.inventory.stopped_dates": "launched {event}; observed {observed}",
    "compute.inventory.observed_date": "observed {observed}",
    "compute.inventory.modified_age": "{days} days before snapshot {snapshot}",
    "compute.inventory.modified_age.one": "1 day before snapshot {snapshot}",
    "compute.inventory.status.running": "running",
    "compute.inventory.status.pending": "pending",
    "compute.inventory.status.stopped": "stopped",
    "compute.inventory.status.stopping": "stopping",
    "compute.inventory.status.shutting-down": "shutting down",
    "compute.inventory.status.terminated": "terminated",
    "compute.inventory.status.unknown": "unknown",
    "compute.inventory.status.collected": "Collected",
    "compute.inventory.status.collected_empty": "Collected, empty",
    "compute.inventory.status.not_collected": "Not collected",
    "compute.inventory.status.service_disabled": "Service disabled",
    "compute.inventory.status.access_denied": "Access denied",
    "compute.inventory.status.error": "Collection error",
    "compute.inventory.status.unverified_source": "Unverified source",
    "compute.deployment.summary": (
        "Observed: {pipelines} pipelines ({without_approval} without manual approval); "
        "{projects} build projects ({privileged} with privileged mode)."
    ),
    "compute.deployment.filters": (
        "Filters: region, resources (exact region and pipeline or build project names)."
    ),
    "compute.deployment.limits": (
        "Limit: saved configuration only. Sources show provider or type, not repositories. "
        "Execution history, approval timing, build overrides and workload links are not verified."
    ),
    "compute.deployment.gaps": "Limit: evidence is incomplete ({statuses}).",
    "compute.deployment.no_scope": "Limit: evidence is incomplete; no verified regional capture.",
    "compute.deployment.empty": "No pipelines or build projects were collected in this scope.",
    "compute.deployment.no_rows": "No matching rows in the selected evidence.",
    "compute.deployment.pipeline": "CodePipeline pipeline",
    "compute.deployment.project": "CodeBuild project",
    "compute.deployment.pipeline.on": "manual approval configured",
    "compute.deployment.pipeline.off": "no manual approval",
    "compute.deployment.pipeline.unknown": "manual approval unknown",
    "compute.deployment.project.on": "privileged mode enabled",
    "compute.deployment.project.off": "privileged mode disabled",
    "compute.deployment.project.unknown": "privileged mode unknown",
    "compute.deployment.unknown": "unknown",
    "compute.deployment.row": "{service} | {region} | {name} | {status}",
    "compute.deployment.source": "Source | {region} | {name} | {service} | {value}",
    "compute.deployment.coverage": "Coverage | {region} | {service} | {status}",
    "compute.inventory.status.malformed": "Malformed evidence",
    "compute.inventory.status.partial": "Partial evidence",
    "compute.containers.summary": (
        "Summary: {definitions} ECS definitions, {flagged} flagged; {clusters} EKS clusters "
        "({enabled} logging on, {disabled} off, {unknown} unknown)."
    ),
    "compute.containers.filters": (
        "Filters: region, resources (exact ECS definition ARN or EKS name)."
    ),
    "compute.containers.limits": (
        "Scope limit: pods and access rules inside clusters are not reviewed. Only revisions of "
        "observed running or pending ECS tasks are checked. EKS support status is not "
        "verified here."
    ),
    "compute.containers.gaps": "Limit: evidence is incomplete ({count} reads: {statuses}).",
    "compute.containers.no_snapshot": "Limit: evidence is incomplete; no verified full snapshot.",
    "compute.containers.no_rows": "No matching rows in the selected evidence.",
    "compute.containers.propose_na": (
        "Proposed not applicable for 6.9: no ECS or EKS clusters in the confirmed scope."
    ),
    "compute.containers.tasks": "ECS tasks",
    "compute.containers.tasks.absent": "no ECS clusters",
    "compute.containers.definitions": "ECS definitions",
    "compute.containers.clusters": "EKS clusters",
    "compute.containers.clusters.absent": "no EKS clusters",
    "compute.containers.coverage": "Coverage | {region} | {kind} | {status}",
    "compute.containers.definition": "ECS definition | {region} | {arn} | {flags}",
    "compute.containers.privileged": "privileged containers: {count}",
    "compute.containers.container": "Privileged container | {region} | {arn} | #{index} | {image}",
    "compute.containers.networkMode": "host networking",
    "compute.containers.pidMode": "host process namespace",
    "compute.containers.ipcMode": "host IPC namespace",
    "compute.containers.none": "no flags in the saved settings",
    "compute.containers.unknown": "settings incomplete or not recorded",
    "compute.containers.eks": (
        "EKS cluster | {region} | {name} | version: {version} | control-plane logging: {logging}"
    ),
    "compute.containers.on": "on ({types})",
    "compute.containers.off": "off",
    "compute.containers.logging_unknown": "unknown",
    "compute.containers.finding_title": "Privileged container or host networking",
    "compute.containers.finding_row": "{region}: {arn} — {flags}",
    "compute.runtime.ecs_image": "ECS container image",
    "compute.runtime.ecs_definition": "ECS definition",
    "compute.runtime.ecs_count": "container references: {count}",
    "compute.runtime.ecs_reference": "container #{index}",
    "compute.runtime.ecs_gap": "Limit: ECS image evidence is incomplete in {count} regional reads.",
    "compute.runtime.summary": "Summary: {total} workloads in the selected evidence.",
    "compute.runtime.workload_counts": "Workloads by type: {counts}",
    "compute.runtime.distinct": "Distinct versions by type: {counts}",
    "compute.runtime.filters": (
        "Filters: region, runtime (exact runtime name, layer ARN, image ID, container image "
        "or platform)."
    ),
    "compute.runtime.limit": (
        "Counts cover only saved observations; missing coverage is not zero. Workloads with "
        "missing runtime or image fields still count. A function can use more than one layer."
    ),
    "compute.runtime.filter_only": "The runtime filter is only supported on 6.2.",
    "compute.runtime.filter_other": "Use region or runtime for 6.2, not VPC or resources.",
    "compute.runtime.no_snapshot": "No verified full snapshot for the runtime inventory.",
    "compute.runtime.lambda_runtime": "Lambda runtime",
    "compute.runtime.lambda_layer": "Lambda layer",
    "compute.runtime.ec2_image": "EC2 image",
    "compute.runtime.lambda_container": "Lambda image package",
    "compute.runtime.lambda_missing": "Lambda runtime not recorded",
    "compute.runtime.ec2_missing": "EC2 image details incomplete",
    "compute.runtime.container": "container image (contents not visible)",
    "compute.runtime.missing": "not shown in saved evidence",
    "compute.runtime.count": "workloads: {count}",
    "compute.runtime.status": "support status: not verified",
    "compute.runtime.source": "official source to consult: {source}",
    "compute.runtime.group_evidence": "Evidence for {kind}: {version}",
    "compute.runtime.package": "package: {value}",
    "compute.runtime.architectures": "architecture: {value}",
    "compute.runtime.launch": "launched: {value}",
    "compute.roles.summary": "Summary: {workloads}, {roles}, {shared} in the selected evidence.",
    "compute.roles.workloads": "{count} workloads with a role",
    "compute.roles.workloads.one": "{count} workload with a role",
    "compute.roles.distinct": "{count} distinct roles",
    "compute.roles.distinct.one": "{count} distinct role",
    "compute.roles.shared_count": "{count} shared roles",
    "compute.roles.shared_count.one": "{count} shared role",
    "compute.roles.filters": "Filters: region, role (exact region or role ARN).",
    "compute.roles.filter_only": "The role filter is only supported on 6.3.",
    "compute.roles.filter_other": "Use region or role for 6.3, not VPC or resources.",
    "compute.roles.limit": (
        "Sharing uses verified assignments in the selected evidence. One observed workload "
        "does not establish exclusive use. Only Lambda functions, EC2 instances and running "
        "or pending ECS tasks are covered. EC2 profiles are not roles. ECS task execution "
        "roles do not count toward sharing; older captures may lack ECS evidence. Unknown "
        "coverage is not evidence of no assignments. Saved configuration does not establish "
        "actual use, and collection times may differ."
    ),
    "compute.roles.role": "Role",
    "compute.roles.shared": "shared among observed workloads",
    "compute.roles.single": "one observed workload",
    "compute.roles.sharing_unverified": "sharing not verified for all observations",
    "compute.roles.status.unverified": "Assignment not verified",
    "compute.roles.status.role_unresolved": "Role unresolved",
    "compute.roles.status.no_profile": "No instance profile",
    "compute.roles.status.conflicting_records": "Conflicting records",
    "compute.roles.status.unresolved": "Role unresolved",
    "compute.roles.status.no_role_configured": "No task role configured",
    "compute.roles.task_limit": "Override: {override}; definition: {definition}",
    "compute.roles.no_snapshot": "No current full snapshot.",
    "compute.roles.unverified_snapshot": "Current full snapshot scope could not be verified.",
    "compute.roles.no_link": "No inventory is linked to the current full snapshot.",
    "compute.roles.unverified_inventory": "Linked inventory could not be verified.",
    "compute.roles.ecs_unavailable": "ECS task inventory unavailable: {reason}",
    "exposure.objective": "{fallback}",
    "exposure.milestone": "{fallback}",
    **{
        f"exposure.script.2.{number}.{field}": "{fallback}"
        for number in range(1, 15)
        for field in ("question", "why", "background")
    },
    "exposure.limits": (
        "Saved evidence only. Automated facts cover 2.1–2.5 for public addresses and "
        "interfaces; no traffic was tested. Listeners and other entry point surfaces are "
        "not verified. Items 2.2, 2.3 and 2.13 use an internet perspective; phase 3 "
        "covers internal traffic."
    ),
    "exposure.counts": (
        "Effective exposure: {effective}; with administration/data ports: {priority}; "
        "apparent exposure: {apparent}."
    ),
    "exposure.counts.2.2": "Open inbound rules: {open_group}; unattached: {none}.",
    "exposure.counts.2.3": (
        "Public subnets: {public_subnet}; shadowed ACL denies: {internet_acl_shadow}."
    ),
    "exposure.watched": "Fixed port lists — Administration: {admin}; data: {data}.",
    "exposure.missing": "{region}: missing or unreadable sources: {keys}.",
    "exposure.nacl_basis": "ACL rules are evaluated in number order; unmatched traffic is denied.",
    "exposure.not_applicable": (
        "Proposed not applicable for 2.5: no instances and no interfaces with a public "
        "address in the confirmed regions. The auditor decides."
    ),
    "exposure.effective": "Effective exposure",
    "exposure.apparent": "Apparent exposure",
    "exposure.none": "Exposes nothing: no attachments",
    "exposure.not_evaluated": "not evaluated",
    "exposure.kind.data": "data",
    "exposure.kind.compute": "compute",
    "exposure.kind.edge": "edge",
    "exposure.resource": (
        "{resource} ({resource_kind}, {region}): {exposure}. Public addresses: {addresses}. "
        "Reachable: {allowed}. Administration: {admin}; data: {data}."
    ),
    "exposure.interface": (
        "{resource} / {interface} ({region}, {subnet}): {verdict}. "
        "Public address candidates: {addresses}; Elastic IP allocations: {elastic_ips}. "
        "Reachable: {allowed}."
    ),
    "exposure.decision": "{interface}: {layer} — {decision}; {rules}.",
    "exposure.open_group": (
        "{group} / {rule} ({region}): {selector}, protocol {protocol}, ports {ports}. "
        "Attached interfaces: {attachments}. {exposure}."
    ),
    "exposure.group_attachment": (
        "{group} / {rule} ({region}): attached to {resource} via {interface}."
    ),
    "exposure.public_subnet": "{subnet} ({region}, {vpc}): public via {table}; network ACL: {acl}.",
    "exposure.internet_acl_rule": (
        "{acl} / {subnet} ({region}): rule {rule} {direction} {action} {cidr}; "
        "protocol {protocol}, ports {ports}."
    ),
    "exposure.internet_acl_shadow": (
        "{acl} / {subnet} ({region}): IPv{version} {direction} deny {deny} "
        "is shadowed by allow {allow}."
    ),
    "exposure.finding_entity": "{resource} ({region}): reachable ports {ports}.",
    "exposure.balancer_scope": (
        "Load balancers: calculated through saved listeners and network rules. "
        "Target reachability models paths from the balancer interfaces; it does not verify "
        "request routing, client-IP preservation, zone selection or target health."
    ),
    "exposure.load_balancer": (
        "{resource} ({balancer_type}, {region}): {public}; {exposure}. "
        "DNS name: {dns}. Reachable listener ports: {allowed}."
    ),
    "exposure.lb_public": "Public entry point",
    "exposure.lb_internal": "Internal, not public",
    "exposure.lb_scheme_unknown": "Public status unknown",
    "exposure.lb_none": "No internet exposure",
    "exposure.listener_label": "{listener} ({protocol}/{port})",
    "exposure.front_leg": "Internet → load balancer, listener {listener}",
    "exposure.target_leg": (
        "Load balancer → target {target} ({protocol}/{port}), listener {listener}"
    ),
    "exposure.leg_verdict": "{leg}: {verdict}.",
    "exposure.lb_decision": (
        "{leg}; {source} → {destination} ({protocol}): {layer} — {decision}; {rules}."
    ),
    "exposure.targets_reachable": "{listener}: entry point and at least one target reachable.",
    "exposure.targets_not_reachable": "Entry point reachable, targets not reachable: {listener}.",
    "exposure.targets_unknown": "Entry point reachable, target reachability unknown: {listener}.",
    "exposure.target_gap": "{listener}: target or forwarding evidence is incomplete.",
    "exposure.effective_target": "{leg}: effective exposure through this listener.",
    "exposure.counts.2.11": (
        "Encrypted listeners: {listener_tls}; obsolete TLS: {obsolete}; unknown: {unknown}."
    ),
    "exposure.tls_scope": (
        "This fact covers load balancer listeners. Cipher suites are listed without rating them."
    ),
    "exposure.tls_gap": "{resource} ({region}): listener evidence missing or unreadable.",
    "exposure.listener_tls": (
        "{resource} ({region}), listener {listener} ({protocol}/{port}): {status}. "
        "Policy: {policies}. Accepted protocols: {protocols}."
    ),
    "exposure.tls_obsolete": "Obsolete TLS accepted",
    "exposure.tls_modern": "Only TLS 1.2 or newer in the saved policy",
    "exposure.tls_unknown": "Accepted protocols unknown",
    "exposure.ciphers": "{listener} — cipher suites: {entries}.",
    "exposure.certificates": "{listener} — certificate ARNs: {entries}.",
    "exposure.certificates_gap": "{listener}: certificate listing missing or unreadable.",
    "exposure.tls_finding_entity": (
        "{resource} ({region}), listener {listener}: accepts {protocols}."
    ),
    "exposure.storage.counts": (
        "Public resources: {public}; shared with specific accounts: {shared_accounts}; "
        "unknown: {unknown}; websites enabled: {websites}; access points: {access_points}."
    ),
    "exposure.storage.scope": (
        "Based on saved policies, grants and sharing settings, not live access. "
        "Website and access point settings alone do not establish public access. "
        "RestrictPublicBuckets blocks existing public policy access; IgnorePublicAcls ignores "
        "existing public ACL grants."
    ),
    "exposure.storage.preventive_flag": "{flag} (preventive only)",
    "exposure.storage.entity": "{resource} ({kind}, {region}): {status}.",
    "exposure.storage.bucket_settings": (
        "{resource} — Policy: {policy}; ACL: {acl}. Block Public Access enabled flags — "
        "account: {account}; bucket: {bucket}. Website hosting: {website}."
    ),
    "exposure.storage.point_settings": (
        "{resource} — Bucket: {bucket}; network origin: {origin}. "
        "Access point Block Public Access enabled flags: {block}."
    ),
    "exposure.storage.shares": "{resource} ({region}) — Shared with AWS accounts: {accounts}.",
    "exposure.storage.s3_bucket": "S3 bucket",
    "exposure.storage.access_point": "S3 access point",
    "exposure.storage.ebs_snapshot": "EBS snapshot",
    "exposure.storage.ami": "AMI",
    "exposure.storage.rds_snapshot": "RDS instance snapshot",
    "exposure.storage.cluster_snapshot": "RDS cluster snapshot",
    "exposure.storage.ecr_repository": "ECR repository",
    "exposure.storage.public": "public",
    "exposure.storage.not_public": "not public",
    "exposure.storage.unknown": "public status unknown",
    "exposure.storage.settings_only": "configuration only",
    "exposure.storage.origin.Internet": "Internet",
    "exposure.storage.origin.VPC": "VPC",
    "exposure.storage.origin.None": "unknown",
    "exposure.storage.website.True": "enabled",
    "exposure.storage.website.False": "not enabled",
    "exposure.storage.website.None": "unknown",
    "exposure.storage.grant.yes": "public grant",
    "exposure.storage.grant.no": "no public grant",
    "exposure.storage.grant.unknown": "unknown",
    "exposure.api.counts": (
        "Without authentication: {unauthenticated}; restricted by resource policy: {restricted}; "
        "unknown: {unknown}; private: {private}; default endpoint disabled: {disabled}; "
        "AppSync configurations: {settings_only}; CORS preflights: {cors_preflight}."
    ),
    "exposure.api.scope": (
        "Saved configuration only: deployments, custom domains, Lambda resource policies and "
        "actual invocation are not verified. AppSync authentication types are listed without "
        "judgement."
    ),
    "exposure.api.entry_counts": (
        "API and function URL configurations listed: {count}. "
        "Public endpoints indicate apparent exposure only."
    ),
    "exposure.api.entry": "{resource} ({surface}, {region}): {status}; {exposure}.",
    "exposure.api.route": "{resource} ({surface}, {region}): {status}; target: {target}.",
    "exposure.api.appsync_auth": "{resource} (AppSync, {region}): authentication types: {auth}.",
    "exposure.api.finding_entity": (
        "{resource} ({region}): configured without authentication; target: {target}."
    ),
    "exposure.api.no_public_endpoint": "no exposure via this endpoint",
    "exposure.api.surface.rest": "API Gateway REST",
    "exposure.api.surface.http": "API Gateway HTTP",
    "exposure.api.surface.websocket": "API Gateway WebSocket",
    "exposure.api.surface.lambda": "Lambda function URL",
    "exposure.api.surface.appsync": "AppSync",
    "exposure.api.status.public": "public entry point",
    "exposure.api.status.unauthenticated": "configured without authentication",
    "exposure.api.status.cors_preflight": "CORS preflight",
    "exposure.api.status.restricted": "restricted by resource policy",
    "exposure.api.status.private": "private, not public",
    "exposure.api.status.disabled": "default execute-api endpoint disabled",
    "exposure.api.status.unknown": "status unknown",
    "exposure.api.status.settings_only": "configuration only",
    "predefined.unauthenticated_api_or_function_url.title": (
        "Unauthenticated API route or function URL"
    ),
    "exposure.managed.counts": (
        "Databases: {effective} effective, {apparent} apparent. Public EKS endpoints: "
        "{world_open} allowing 0.0.0.0/0, {public_endpoint} other."
    ),
    "exposure.managed.eks_scope": (
        "EKS endpoint configuration only; it does not prove reachability or Kubernetes access."
    ),
    "exposure.managed.not_applicable": (
        "Proposed not applicable for 2.8: no RDS or Aurora instances or clusters "
        "and no EKS clusters in the confirmed regions."
    ),
    "exposure.managed.database": (
        "{resource} ({region}, {engine}, TCP {port}): {status} — {reason}. "
        "Interfaces: {interfaces}."
    ),
    "exposure.managed.database_path": "{resource} via {interface}: {verdict} — {reasons}.",
    "exposure.managed.attribution.requester": (
        "{resource} via {interface}: attributed by requester ARN."
    ),
    "exposure.managed.attribution.inferred": (
        "{resource} via {interface}: Inferred attribution. "
        "Matching VPC {vpc} and DB subnet group member {subnet}."
    ),
    "exposure.managed.attribution.inferred_ambiguous": (
        "{resource} via {interface}: Ambiguous inferred attribution. "
        "Matching VPC {vpc} and DB subnet group member {subnet}."
    ),
    "exposure.managed.attribution.groups": (
        "{resource} via {interface}: identical security group set: {names}."
    ),
    "exposure.managed.attribution.other_candidates": (
        "{resource} via {interface}: Other candidates: {names}."
    ),
    "exposure.managed.reason.reachable": (
        "reachable from the internet on the database endpoint port"
    ),
    "exposure.managed.reason.unreachable": (
        "public access is enabled, but the saved path blocks access"
    ),
    "exposure.managed.reason.unknown": (
        "public access is enabled, but reachability could not be established"
    ),
    "exposure.managed.reason.unattributed": (
        "public access is enabled, but there is no attributable interface"
    ),
    "exposure.managed.reason.port_missing": (
        "public access is enabled, but its endpoint port was not saved"
    ),
    "exposure.managed.eks": (
        "EKS {resource} ({region}, VPC {vpc}): {status}; private access {private}."
    ),
    "exposure.managed.cidrs": "{resource} — allowed CIDRs: {cidrs}.",
    "exposure.managed.world_open": "public endpoint allows 0.0.0.0/0",
    "exposure.managed.public_endpoint": "public endpoint enabled",
    "exposure.managed.enabled": "enabled",
    "exposure.managed.disabled": "disabled",
    "exposure.policy.counts": (
        "Saved active external access findings: {findings} across {resources} resources."
    ),
    "exposure.policy.analyzers_missing": (
        "Declared limitation ({region}): saved evidence does not verify Access Analyzer status."
    ),
    "exposure.policy.no_active_analyzer": (
        "Declared limitation ({region}): no active external access analyzer; "
        "resource policies were not verified here."
    ),
    "exposure.policy.findings_missing": (
        "Declared limitation ({region}): an external access analyzer is active, "
        "but its findings are not available in saved evidence."
    ),
    "exposure.policy.findings_incomplete": (
        "Declared limitation ({region}): some saved findings are unreadable."
    ),
    "exposure.policy.finding": (
        "{resource} ({resource_type}, {region}): {status}. Finding {finding} from {analyzer}."
    ),
    "exposure.policy.status.public": "public access",
    "exposure.policy.status.external": "non-public external access",
    "exposure.policy.status.unknown": "external access (public status unknown)",
    "exposure.policy.principals": "Finding {finding} — principals: {entries}.",
    "exposure.policy.actions": "Finding {finding} — actions: {entries}.",
    "predefined.managed_database_effective_exposure.title": (
        "Managed database with effective exposure"
    ),
    "predefined.managed_database_effective_exposure.entity": (
        "{resource} ({region}): the matched network path is reachable from the internet "
        "on TCP {port}."
    ),
    "predefined.eks_endpoint_open_to_internet.title": "EKS endpoint allows 0.0.0.0/0",
    "predefined.eks_endpoint_open_to_internet.entity": (
        "The public endpoint for {resource} ({region}) allows 0.0.0.0/0."
    ),
    "predefined.public_snapshot_or_image.title": "Public snapshot or AMI",
    "predefined.public_s3_bucket.title": "Public S3 bucket not blocked by Block Public Access",
    "exposure.egress.counts": (
        "Resources with initiating interfaces: {resources}. Interfaces reachable: {reachable}; "
        "unreachable: {unreachable}; unknown: {unknown}."
    ),
    "exposure.egress.scope": (
        "Verdicts are for the internet destination modeled by the network-path engine, not "
        "particular remote hosts. Listed private endpoints are configured in the VPC; reachability "
        "to them is not evaluated here."
    ),
    "exposure.egress.interface": (
        "{resource} — {interface} in {region}, {vpc}/{subnet}: {verdict}; allowed: {allowed}. "
        "Subnet tier: {tier}; route table: {table} ({association}); "
        "security group egress: {groups}; VPC endpoints: {endpoints}."
    ),
    "exposure.egress.gateway": (
        "{interface} → {peer} via {way} {target}; ports with a path: {allowed}."
    ),
    "exposure.egress.endpoint": "{vpc}: private endpoint {endpoint} ({endpoint_type}) — {service}.",
    "exposure.dns.counts": (
        "Hosted zones listed: {zones}. Candidates: {candidate}; "
        "delegations for review: {delegation_review}; "
        "not verifiable: {not_verifiable}; not visible: {not_visible}; matched: {matched}."
    ),
    "exposure.dns.scope": (
        "Alias, CNAME and NS only; ordinary A/AAAA and TXT records are not retained. "
        "A candidate matches an AWS target pattern but is missing from the saved inventory. "
        "It is not a finding or proof of ownership, deletion or a dangling record. "
        "Other accounts are not visible. "
        "Beanstalk environments and AWS public IPv4 range membership cannot be verified offline."
    ),
    "exposure.dns.record": (
        "{name} ({type}), {zone_type} zone {zone} → {targets}; alias target zone: {alias_zone}. "
        "{status} ({target_type})."
    ),
    "exposure.dns.public": "public",
    "exposure.dns.private": "private",
    "exposure.dns.status.candidate": "Candidate for review",
    "exposure.dns.status.delegation_review": "Delegation for review",
    "exposure.dns.status.not_verifiable": "Not verifiable",
    "exposure.dns.status.not_visible": "Not visible in the account snapshot",
    "exposure.dns.status.matched": "Matched in saved evidence",
    "exposure.dns.target.hosted_zone": "saved hosted zone, record not verified",
    "exposure.dns.target.s3_website": "S3 website bucket",
    "exposure.dns.target.cloudfront": "CloudFront distribution",
    "exposure.dns.target.load_balancer": "load balancer",
    "exposure.dns.target.beanstalk": "Elastic Beanstalk environment",
    "exposure.dns.target.public_ipv4": "public IPv4 address",
    "exposure.dns.target.outside_inventory": "target outside the saved inventory",
    "exposure.dns.target.delegation": "NS delegation",
    "exposure.dns.target.unreadable": "unreadable record",
    "predefined.expired_certificate.title": "Expired ACM certificate",
    "predefined.imported_certificate_expiring.title": (
        "Imported ACM certificate expiring within 30 days"
    ),
    "exposure.acm.counts": (
        "ACM certificates: {total}; expired: {expired}; expiring within 30 days: {expiring}; "
        "expiry unknown: {unknown}; orphaned: {orphaned}; weak RSA: {weak_rsa}."
    ),
    "exposure.acm.scope": (
        "Expiry is evaluated at collection time. Orphaned means neither ACM InUseBy nor a "
        "saved listener, distribution or custom domain references the certificate."
    ),
    "exposure.acm.not_applicable": (
        "Proposed not applicable for 2.12: successful ACM listings returned no certificates "
        "in any scanned region. The auditor decides."
    ),
    "exposure.acm.certificate": (
        "{domain} ({region}) — {resource}; {type}; ACM status: {status}; {use}; {key_info}; "
        "renewal eligibility: {renewal}. Valid from {not_before} until {not_after}: {expiry} "
        "at collection ({collected_at})."
    ),
    "exposure.acm.key_size": "{algorithm} ({bits} bits)",
    "exposure.acm.weak_rsa": "RSA below 2048 bits",
    "exposure.acm.expiry.expired": "expired",
    "exposure.acm.expiry.expiring": "expiring within 30 days",
    "exposure.acm.expiry.valid": "not expiring within 30 days",
    "exposure.acm.expiry.unknown": "expiry unknown",
    "exposure.acm.type.IMPORTED": "Imported",
    "exposure.acm.type.AMAZON_ISSUED": "AWS-issued",
    "exposure.acm.type.PRIVATE": "Private CA-issued",
    "exposure.acm.use.in_use": "In use",
    "exposure.acm.use.orphaned": "Orphaned",
    "exposure.acm.use.unknown": "Usage unknown",
    "exposure.acm.wildcards": "{arn} — wildcard names: {entries}.",
    "exposure.acm.sans": "{arn} — subject alternative names: {entries}.",
    "exposure.acm.usage": "{arn} — referenced by {source}: {entries}.",
    "exposure.acm.source.acm/certificates": "ACM InUseBy",
    "exposure.acm.source.elbv2/load_balancers": "ELBv2 listeners",
    "exposure.acm.source.elb/load_balancers": "Classic Load Balancer listeners",
    "exposure.acm.source.cloudfront/distributions": "CloudFront viewer certificates",
    "exposure.acm.source.apigateway/domain_names": "API Gateway REST custom domains",
    "exposure.acm.source.apigatewayv2/domain_names": "API Gateway v2 custom domains",
    "exposure.acm.finding": "{arn} ({region}) — expires {expiry}; collected {capture}.",
    "predefined.obsolete_tls_accepted.title": "TLS older than 1.2 accepted",
    "predefined.bypassable_cloudfront_origin.title": "Bypassable CloudFront origin",
    "predefined.internet_entry_without_waf.title": "Internet entry point without WAF",
    "exposure.edge.entry_count": "Enabled CloudFront distributions: {count}.",
    "exposure.edge.public_entry": (
        "CloudFront {resource} ({region}): {dns}; aliases: {aliases}; {exposure}."
    ),
    "exposure.edge.counts": (
        "CloudFront distributions: {cloudfront_edge}; internet-facing ALBs: {alb_edge}; "
        "API stages: {api_stage_edge}; WAF associated: {associated}; no WAF association: {absent}; "
        "bypassable origins of enabled distributions: {bypassable}."
    ),
    "exposure.edge.no_controls": (
        "No CloudFront distributions or WAF web ACLs were found in the saved account scope."
    ),
    "exposure.edge.scope": (
        "CloudFront links use saved origin hostnames, not DNS aliases, custom domain API mappings "
        "or stage routing. WAF shows direct associations, not rule behaviour. Origin bypass "
        "describes the saved configuration, not verified reachability."
    ),
    "exposure.edge.distribution": (
        "CloudFront {resource} ({region}, {enabled}): {dns}; aliases: {aliases}; "
        "WAF: {waf}; web ACL: {web_acls} (ID: {web_acl_id}); minimum TLS policy: {policy}."
    ),
    "exposure.edge.origin": (
        "CloudFront {distribution} → origin {id}: {domain} ({origin_type}; {resource}); "
        "{bypass}. Origin protocol policy: {protocol}; OAC: {oac}; OAI: {oai}."
    ),
    "exposure.edge.origin_type.s3": "S3",
    "exposure.edge.origin_type.s3_website": "S3 website",
    "exposure.edge.origin_type.vpc": "VPC origin",
    "exposure.edge.origin_type.custom": "Custom origin",
    "exposure.edge.origin_type.alb": "Internet-facing ALB",
    "exposure.edge.origin_type.unknown": "Unknown origin type",
    "exposure.edge.origin.bypassable": "Bypassable",
    "exposure.edge.origin.restricted": "Restricted by the assessed origin setting",
    "exposure.edge.origin.unknown": "Bypass not determined",
    "exposure.edge.alb_edge": (
        "ALB {resource} ({region}): {dns}; CloudFront: {cloudfront} ({distributions}); "
        "WAF: {waf}; web ACLs: {web_acls}."
    ),
    "exposure.edge.api_stage_edge": (
        "API Gateway {api} stage {resource} ({region}): CloudFront: {cloudfront} "
        "({distributions}); WAF: {waf}; web ACLs: {web_acls}."
    ),
    "exposure.edge.default_disabled": (
        "Default API endpoint disabled; public access via custom domain not determined."
    ),
    "exposure.edge.enabled": "enabled",
    "exposure.edge.disabled": "disabled",
    "exposure.edge.waf.associated": "associated",
    "exposure.edge.waf.absent": "no association",
    "exposure.edge.waf.unknown": "association unknown",
    "exposure.edge.waf.unsupported": "direct association not supported",
    "exposure.edge.cloudfront.managed": "API Gateway edge-optimized endpoint",
    "exposure.edge.cloudfront.referenced": "saved origin hostname match",
    "exposure.edge.cloudfront.no_match": "no saved origin hostname match",
    "exposure.edge.cloudfront.unknown": "origin linkage unknown",
    "exposure.edge.tls_counts": (
        "Encrypted listeners: {listener_tls}; CloudFront viewer policies: {cloudfront_tls}; "
        "API Gateway domain configurations: {api_domain_tls}; obsolete TLS: {obsolete}; "
        "unknown: {unknown}."
    ),
    "exposure.edge.tls_scope": (
        "Covers load balancer listeners, enabled CloudFront distributions and API Gateway "
        "custom domains. Saved listener cipher suites are listed without rating them."
    ),
    "exposure.edge.cloudfront_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Minimum TLS policy: {policy}; "
        "SSL support: {ssl_support}; certificate ARNs: {certificates}."
    ),
    "exposure.edge.default_certificate": "default CloudFront certificate (*.cloudfront.net)",
    "exposure.edge.cloudfront_default_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Minimum TLS policy: {policy}; "
        "SSL support: {ssl_support}. Uses the {certificate}. "
        "The minimum protocol cannot be raised without a custom certificate."
    ),
    "exposure.edge.finding_default_tls": (
        "{resource} ({region}): uses the {certificate}, whose policy {policy} "
        "accepts TLS older than 1.2."
    ),
    "exposure.edge.api_domain_tls": (
        "API Gateway {api} domain {resource} ({region}): {status}. Security policy: {policy}; "
        "endpoint types: {endpoints}; certificate ARNs: {certificates}."
    ),
    "exposure.edge.finding_origin": (
        "CloudFront {distribution}, origin {id} ({domain}): {resource} is not restricted to "
        "CloudFront by the assessed origin setting."
    ),
    "exposure.edge.finding_no_waf": "{resource} ({region}), {dns}: no associated WAF web ACL.",
    "exposure.edge.finding_tls": (
        "{resource} ({region}): policy {policy} accepts TLS older than 1.2."
    ),
    "predefined.admin_port_effective_exposure.title": (
        "Effective exposure on an administration port"
    ),
    "predefined.data_port_effective_exposure.title": "Effective exposure on a data port",
    "segmentation.objective": "{fallback}",
    "segmentation.milestone": "{fallback}",
    "segmentation.script.objective": "Objective: {value}",
    "segmentation.script.milestone": "Milestone: {value}",
    "segmentation.script.question": "Question: {value}",
    "segmentation.script.why": "Why it matters: {value}",
    "segmentation.script.background": "Background: {value}",
    **{
        f"segmentation.script.3.{number}.{field}": "{fallback}"
        for number in range(1, 13)
        for field in ("question", "why", "background")
    },
    "segmentation.limits": (
        "Limits: reachability is calculated from saved rules, not measured traffic. Only VPCs "
        "and peering in the same account are visible; firewall and appliance rules are not "
        "interpreted."
    ),
    "segmentation.summary": "Summary — {title} ({regions} regions)",
    "segmentation.counts.3.1": (
        "VPCs: {vpc}; subnets: {subnet}; interfaces in default VPCs: {default_vpc_with_resources}."
    ),
    "segmentation.counts.3.2": (
        "NACLs: {acl}; subnet associations: {acl_association}; shadowed denies: "
        "{nacl_deny_shadowed}."
    ),
    "segmentation.counts.3.3": (
        "Broad ingress rules: {broad_ingress}; prefix-list sources not evaluated: "
        "{prefix_not_evaluated}."
    ),
    "segmentation.counts.3.4": (
        "Egress by group — unrestricted: {egress_unrestricted}; broad: {egress_broad}; "
        "restricted: {egress_restricted}; unknown: {egress_unknown}."
    ),
    "segmentation.sensitive.proposals": (
        "Candidate sensitive resources: {count}. Confirm or add resources before calculating."
    ),
    "segmentation.sensitive.calculated": (
        "Confirmed destinations in scope: {targets}; source groups: {groups}; "
        "interface pairs with unknown results: {unknown}. Internet sources are excluded."
    ),
    "segmentation.sensitive.only": "Resources are only supported on item 3.5.",
    "segmentation.sensitive.candidate": (
        "{region}, {vpc}: {resource} (ENI {interface}) — {category}; "
        "interface type: {interface_type}; requester: {requester}."
    ),
    "segmentation.sensitive.target": "Destination: {destination} ({region}, {vpc}).",
    "segmentation.sensitive.group": (
        "{source} ({source_region}; {attribution}) → {destination} ({region}, {vpc}): "
        "{verdict} ({pairs} interface pairs)."
    ),
    "segmentation.sensitive.allowed": (
        "{source} → {destination}: allowed {protocol}, ports: {ports}."
    ),
    "segmentation.sensitive.portless": "not applicable",
    "segmentation.sensitive.block": ("{source_eni} → {destination_eni}: {layer} blocks — {rule}."),
    "segmentation.sensitive.unknown": ("{source_eni} → {destination_eni}: unknown — {limits}"),
    "segmentation.sensitive.peer_unknown": (
        "{destination}: unknown coverage in peered VPC {peer_vpc} ({peer_region}); "
        "interface evidence is missing or unreadable."
    ),
    "segmentation.sensitive.unresolved": "Could not resolve {selector} from saved evidence.",
    "segmentation.sensitive.ambiguous": (
        "Ambiguous identifier {selector}; choose a candidate: "
        "{resource} ({service}, {region}, {vpc}; ENI {interface})."
    ),
    "segmentation.sensitive.unavailable": "{selector} ({region}, {vpc}): unknown — {reason}",
    "segmentation.sensitive.type.rds": "RDS database",
    "segmentation.sensitive.type.rds_instance": "RDS instance in the inventory",
    "segmentation.sensitive.type.rds_cluster": "RDS cluster in the inventory",
    "segmentation.sensitive.type.elasticache": "ElastiCache cache",
    "segmentation.sensitive.type.redshift": "Redshift data warehouse",
    "segmentation.sensitive.type.opensearch": "OpenSearch cluster",
    "segmentation.sensitive.type.efs": "EFS file system",
    "segmentation.sensitive.type.fsx": "FSx file system",
    "segmentation.sensitive.type.lambda": "Lambda workload with a VPC interface",
    "segmentation.counts.3.6": (
        "Default groups with rules or in use: {default_security_group_in_use_or_with_rules}; "
        "unattached groups: {unattached_security_group}; rules without descriptions: "
        "{security_group_rule_without_description}; groups shared across tiers: "
        "{security_group_cross_tier}."
    ),
    "segmentation.counts.3.7": (
        "Subnets: {subnet_table}; main tables: {main_table}; main-table internet routes: "
        "{main_route_table_internet_egress}; dead targets: {deleted_route_target}; blackholes: "
        "{blackhole}."
    ),
    "segmentation.details": "Details start on page {page}.",
    "segmentation.no_matches": "No matching observations in the saved evidence.",
    "segmentation.no_fact": "No derived facts declared for this item.",
    "segmentation.process": (
        "Address this through an auditor statement or a client question, not through a technical "
        "fact."
    ),
    "segmentation.no_snapshot": "No current snapshot; evidence not collected.",
    "segmentation.not_applicable": (
        "Proposed not applicable for 3.2–3.7: no network interfaces were found in any confirmed "
        "region. The auditor decides; nothing has been recorded."
    ),
    "segmentation.coverage": "{region}: missing or unreadable sources: {unknown}.",
    "segmentation.row.vpc": (
        "{vpc}: CIDRs {cidrs}; default VPC: {default}; network interfaces: {interfaces}{hints}."
    ),
    "segmentation.row.subnet": (
        "{vpc} / {az} / {subnet} ({cidr}): {tier}; effective table: {table}{hints}."
    ),
    "segmentation.row.acl": (
        "{acl} ({vpc}): {default}; associations: {associations}. Restricts compared with "
        "allow-all: IPv4 inbound {in4}, outbound {out4}; IPv6 inbound {in6}, outbound {out6}."
    ),
    "segmentation.row.acl_association": "{acl} is associated with {subnet} ({vpc}).",
    "segmentation.row.subnet_table": "{subnet} ({vpc}): {table} — {association}.",
    "segmentation.row.main_table": "Main table for {vpc}: {table}; internet egress: {egress}.",
    "segmentation.row.blackhole": "{table} ({vpc}): blackhole route {destination} → {target}.",
    "segmentation.row.default_vpc_with_resources": (
        "{vpc}: interface {interface}{attachment} in the default VPC."
    ),
    "segmentation.row.nacl_deny_shadowed": (
        "{acl} ({vpc}), {direction} IPv{version}: deny rule {deny} is shadowed by allow rule "
        "{allow}."
    ),
    "segmentation.row.deleted_route_target": (
        "{table} ({vpc}): route {destination} → {target}; target gone or no longer attached."
    ),
    "segmentation.row.main_route_table_internet_egress": (
        "Main table {table} ({vpc}): internet egress route {destination} → {target}."
    ),
    "segmentation.row.broad_ingress": (
        "{group} ({vpc}), broad ingress rule {rule}: source {selector}; protocol {protocol}; "
        "ports {ports}; covers a VPC CIDR: {covers_vpc}; any IP: {world}; "
        "description: {description}."
    ),
    "segmentation.row.prefix_not_evaluated": (
        "{group} ({vpc}), rule {rule}: prefix list {selector} not evaluated; "
        "no resolved entries saved."
    ),
    "segmentation.row.security_group_egress": (
        "{group} / {group_name} ({vpc}): {classification} egress; "
        "attached interfaces: {attachments}."
    ),
    "segmentation.row.security_group_egress_rule": (
        "{group} ({vpc}), egress rule {rule}: destination {selector}; protocol {protocol}; "
        "ports {ports}; covers a VPC CIDR: {covers_vpc}; any IP: {world}; "
        "description: {description}."
    ),
    "segmentation.row.security_group_attachments": (
        "{group} ({vpc}): attached interfaces: {attachments}."
    ),
    "segmentation.row.security_group_attachment": (
        "{group} ({vpc}): interface {interface}; resource {resource}."
    ),
    "segmentation.row.security_group_tier_attachment": (
        "{group} ({vpc}): {tier} subnet {subnet}; interface {interface}; resource {resource}."
    ),
    "segmentation.row.security_group_ingress_all_vpc": (
        "{group} ({vpc}): ingress rule {rule} allows all ports and protocols from a whole "
        "VPC CIDR or more ({selector})."
    ),
    "segmentation.row.unrestricted_security_group_egress": (
        "{group} ({vpc}): unrestricted egress to any IP in at least one address family."
    ),
    "segmentation.row.default_security_group_in_use_or_with_rules": (
        "{group} ({vpc}): default group with rules or attached to an interface."
    ),
    "segmentation.row.unattached_security_group": (
        "{group} / {group_name} ({vpc}): no attached interface."
    ),
    "segmentation.row.security_group_rule_without_description": (
        "{group} ({vpc}): {direction} rule {rule} has no description."
    ),
    "segmentation.row.security_group_cross_tier": (
        "{group} ({vpc}): shared across subnet tiers: {tiers}."
    ),
    "segmentation.hints": " (name/tag hints: {hints})",
    "segmentation.page": "Page {page} of {total}",
    "segmentation.page_range": "Page out of range; choose 1 to {total}.",
    "segmentation.heading": "Item {item} | Evidence and facts",
    "segmentation.value.unknown": "Unknown",
    "segmentation.value.none": "None",
    "segmentation.value.yes": "Yes",
    "segmentation.value.no": "No",
    "segmentation.value.default": "Default",
    "segmentation.value.custom": "Custom",
    "segmentation.value.public": "Public",
    "segmentation.value.private": "Private (NAT)",
    "segmentation.value.isolated": "Isolated",
    "segmentation.value.egress_only": "IPv6 egress only",
    "segmentation.value.main": "Inherited main table",
    "segmentation.value.explicit": "Explicit association",
    "segmentation.value.inbound": "inbound",
    "segmentation.value.outbound": "outbound",
    "segmentation.value.all_traffic": "All protocols",
    "segmentation.value.all_ports": "All ports",
    "segmentation.value.unrestricted": "Unrestricted",
    "segmentation.value.broad": "Broad",
    "segmentation.value.restricted": "Restricted",
    "segmentation.value.requester": "Requester",
    "segmentation.value.see_vpc_rows": "See VPC details",
    "segmentation.value.accepter": "Accepter",
    "segmentation.value.local": "Local",
    "segmentation.value.remote": "Remote",
    "segmentation.counts.3.8": (
        "Peering: {peer}. Transit gateways: {transit_gateway}; attachments: {transit_attachment}; "
        "route tables: {transit_table}; route observations: {tgw_route}. VPNs: {vpn}. "
        "Direct Connect: {dx_connection} connections, {dx_interface} virtual interfaces, "
        "{dx_gateway} gateways. PrivateLink services: {private_link}. "
        "Incomplete child listings: {connection_gap}."
    ),
    "segmentation.connections.limits": (
        "These are saved configurations, not traffic tests. Reachability beyond transit gateways, "
        "VPNs, Direct Connect or other accounts is unknown. PrivateLink permissions are not "
        "evidence of a connected consumer VPC."
    ),
    "segmentation.counts.3.9": (
        "VPCs with interfaces: {endpoint_vpc}; service observations: {endpoint_service_in_use}; "
        "endpoints: {private_endpoint}; services without endpoints: {endpoint_service_missing}; "
        "full-access policies: {endpoint_full_access_policy}."
    ),
    "segmentation.counts.3.10": (
        "VPCs classified or marked unclassified: {vpc_environment}; "
        "links to confirm: {environment_connection}."
    ),
    "segmentation.counts.3.11": "VPCs assessed for inspection coverage: {vpc_inspection}.",
    "segmentation.limits.3.9": (
        "Inventory indicates service presence in the region (account-wide for S3), not usage "
        "by a specific VPC. Endpoint presence does not verify connectivity."
    ),
    "segmentation.coverage.3.9": "{region}: missing or inconclusive evidence: {unknown}.",
    "segmentation.limits.3.9.service_usage": (
        "Evidence indicates presence in the region (account-wide for S3), not usage by a specific "
        "VPC. Saved metric filters can confirm CloudWatch Logs usage, but no filters does not rule "
        "out log groups. STS is always available. Endpoint presence does not verify connectivity."
    ),
    "segmentation.limits.3.10": (
        "Classifications are inferences from tags and names. Links are configured relationships, "
        "not verified reachability."
    ),
    "segmentation.limits.3.11": (
        "Coverage shows firewall placement and completed DNS Firewall associations only. "
        "Rules are not interpreted; traffic inspection is not verified."
    ),
    "segmentation.row.endpoint_vpc": (
        "Observation — {vpc}: services present in the linked inventory: {services}; "
        "endpoints: {endpoints}."
    ),
    "segmentation.row.endpoint_service_in_use": (
        "Observation — {vpc}: service in inventory: {service}."
    ),
    "segmentation.row.endpoint_vpc_observed": (
        "Observation — {vpc}: services evidenced or always available: {services}; "
        "endpoints: {endpoints}."
    ),
    "segmentation.row.endpoint_service_evidenced": (
        "Observation — {vpc}: service evidenced: {service}."
    ),
    "segmentation.row.endpoint_service_always_available": (
        "Observation — {vpc}: {service}: always available; VPC usage not established."
    ),
    "segmentation.row.endpoint_service_missing": (
        "Observation — {vpc}: no endpoint listed for {service}."
    ),
    "segmentation.row.private_endpoint": (
        "Observation — {vpc}: {endpoint} ({endpoint_type}), {service}; policy: {policy}."
    ),
    "segmentation.row.endpoint_full_access_policy": (
        "{endpoint} ({vpc}): full-access endpoint policy."
    ),
    "segmentation.row.vpc_environment": (
        "Inference — {vpc}: {environment}; matched tag or name: {hint}."
    ),
    "segmentation.row.vpc_environment_unclassified": (
        "Inference — {vpc}: {environment}; examined tag or name: {hint}."
    ),
    "segmentation.row.environment_connection": (
        "Confirm this link: production {prod_vpc} ({prod_region}) and {environment} {other_vpc} "
        "({other_region}) via {method} {entity}."
    ),
    "segmentation.row.vpc_inspection": (
        "{vpc}: Network Firewall coverage: {network_firewall}; "
        "DNS Firewall coverage: {dns_firewall}."
    ),
    "segmentation.row.network_firewall": (
        "{vpc}: Network Firewall {firewall}; policy ARN: {policy_arn}."
    ),
    "segmentation.row.network_firewall_subnet": (
        "{vpc}: Network Firewall {firewall} is placed in {subnet}."
    ),
    "segmentation.row.dns_firewall_association": (
        "{vpc}: DNS Firewall rule group {group}; association status: {state}."
    ),
    "segmentation.row.firewall_without_vpc": (
        "Network Firewall {firewall}: no VPC placement recorded."
    ),
    "segmentation.value.production": "production",
    "segmentation.value.development": "development",
    "segmentation.value.test": "test",
    "segmentation.value.unclassified": "unclassified",
    "segmentation.value.peering": "peering",
    "segmentation.value.shared_transit_gateway": "shared transit gateway",
    "segmentation.value.full_access": "full access",
    "segmentation.value.not_full_access": "no unconditional wildcard grant found",
    "predefined.endpoint_full_access_policy.title": "Full-access VPC endpoint policy",
    "segmentation.connections.Routes": "transit gateway routes",
    "segmentation.connections.AllowedPrincipals": "allowed principals",
    "segmentation.connections.Associations": "Direct Connect gateway associations",
    "segmentation.connections.Attachments": "Direct Connect gateway attachments",
    "segmentation.connections.truncated": "truncated; more results were reported",
    "segmentation.connections.unknown": "completeness not established",
    "segmentation.connections.access_denied": "access denied",
    "segmentation.connections.service_disabled": "service unavailable",
    "segmentation.connections.error": "read failed",
    "segmentation.row.connection_gap": "{entity}: {listing} incomplete ({state}).",
    "segmentation.row.connection_vpc": "{entity}: local VPC {vpc} ({location}).",
    "segmentation.row.peer": "VPC peering {entity} — {state}; local VPCs: {local}.",
    "segmentation.row.peer_side": (
        "{entity} — {role}: VPC {network}, account {account}, region {location}."
    ),
    "segmentation.row.peer_cidr": "{entity}: saved network for {network}: {destination}.",
    "segmentation.row.connection_route": (
        "{entity}: table {table}, {destination} → {target} ({state}); local VPCs: {local}."
    ),
    "segmentation.row.transit_gateway": (
        "Transit gateway {entity} — {state}; account {account}; local VPCs: {local}."
    ),
    "segmentation.row.transit_attachment": (
        "Transit attachment {entity} on {gateway} — {state}; {resource_type} {resource}, "
        "resource account {account}, gateway account {owner}; local VPC: {local}; "
        "table association {table} ({association_state})."
    ),
    "segmentation.row.transit_table": (
        "Transit route table {entity} on {gateway} — {state}; associated local VPCs: {local}."
    ),
    "segmentation.row.tgw_route": (
        "Transit table {entity}: {destination} → {target} / {resource}, account {account}; "
        "{route_type}, {state}; route table announcement: {announcement}."
    ),
    "segmentation.row.vpn": (
        "VPN {entity} — {state}; local gateway {gateway}; local VPCs: {local}; "
        "customer gateway {customer}, address {address}."
    ),
    "segmentation.row.vpn_network": "VPN {entity}: {side} network selector {destination}.",
    "segmentation.row.vpn_static_route": "VPN {entity}: static route {destination} ({state}).",
    "segmentation.row.dx_connection": (
        "Direct Connect {entity} — {state}; account {account}; local VPCs: {local}."
    ),
    "segmentation.row.dx_interface": (
        "Direct Connect virtual interface {entity} — {state}; type {interface_type}; "
        "connection {connection}; gateway {gateway}; interface account {account}; "
        "local VPCs: {local}; customer address {address}, ASN {asn}."
    ),
    "segmentation.row.dx_gateway": (
        "Direct Connect gateway {entity} — {state}; account {account}; local VPCs: {local}."
    ),
    "segmentation.row.dx_attachment": (
        "Direct Connect gateway {entity}: attachment to {interface} ({interface_type}, {location}, "
        "account {account}) — {state}."
    ),
    "segmentation.row.dx_association": (
        "Direct Connect gateway {entity}: association {association_id} to "
        "{resource_type} {network} ({location}, account {account}) — {state}; local VPCs: {local}."
    ),
    "segmentation.row.dx_filter_prefix": (
        "Direct Connect interface {entity}: configured route filter prefix {destination}."
    ),
    "segmentation.row.dx_allowed_prefix": (
        "Direct Connect association {entity}: allowed prefix {destination}."
    ),
    "segmentation.row.private_link": (
        "PrivateLink service {entity} — {state}; local VPCs: {local}; "
        "acceptance required: {acceptance}."
    ),
    "segmentation.row.private_link_balancer": (
        "PrivateLink {entity}: load balancer {balancer}, account {account}; local VPC: {local}."
    ),
    "segmentation.row.private_link_principal": (
        "PrivateLink {entity}: Allowed principal {principal} ({principal_type}), account {account}."
    ),
    "segmentation.row.private_link_no_principals": "PrivateLink {entity}: no allowed principals.",
    "predefined.security_group_ingress_all_vpc.title": (
        "Security group ingress open to a whole VPC CIDR"
    ),
    "predefined.unrestricted_security_group_egress.title": "Unrestricted security group egress",
    "predefined.default_security_group_in_use_or_with_rules.title": (
        "Default security group with rules or in use"
    ),
    "predefined.default_vpc_with_resources.title": "Resources in the default VPC",
    "predefined.nacl_deny_shadowed.title": "NACL deny shadowed by an allow-all",
    "predefined.deleted_route_target.title": "Route to a target that no longer exists",
    "predefined.main_route_table_internet_egress.title": "Main route table with internet egress",
    "reference": "Reference",
    "confirmation.expired": (
        "The confirmation expired without a reply. Nothing was changed. Request the action again."
    ),
    "logbook.full_hint": " [full: seq={seq}]",
    "logbook.answering_models": "Models: {models}",
    "logbook.unknown_entry": "No logbook entry with that number.",
    "permissions.broad_action_compaction": (
        "Explicit actions are counted, not listed. "
        "Full statements are in the policy's saved evidence."
    ),
    "permissions.aws_managed_summary": (
        "AWS managed policies are summarized. Filter by policy to see its full statements."
    ),
    "permissions.unassigned": "Not assigned to users or roles in the verified evidence.",
    "permissions.statement_index": (
        "Assignment signals refer to statement numbers in matching_statements. "
        "matched_actions shows declared patterns that match the {item_id} vocabulary; "
        "omitted_actions counts the other declared actions. "
        "Full statements are in the policy's saved evidence."
    ),
    "finding.accept": "Accept proposed finding {finding_id} (severity: {severity})?",
    "finding.declaration": "Auditor declaration",
    "finding.edit": "Edit accepted finding {finding_id}? Before → After",
    "finding.field.severity": "Severity",
    "finding.field.title": "Title",
    "finding.field.description": "Description",
    "predefined.weak_password_policy.title": "Weak password policy",
    "predefined.weak_password_policy.revalidation": (
        "{key} in {region}: affected requirements changed"
    ),
    "predefined.weak_password_policy.affected": "Affected: IAM account password policy.",
    "predefined.weak_password_policy.default_baseline": (
        "Drystone default baseline (no framework): at least {length} characters; prevent reuse "
        "of the last {count} passwords; require uppercase and lowercase letters, numbers, and "
        "symbols. No expiry threshold."
    ),
    "predefined.weak_password_policy.pci_baseline": (
        "{framework}: at least {length} characters with both letters and numbers (8.3.6); "
        "prevent reuse of the last {count} passwords (8.3.7); at most {days} days before expiry "
        "when the password is the only factor (8.3.9)."
    ),
    "predefined.weak_password_policy.letters": "Letters are not required.",
    "predefined.weak_password_policy.expiry": (
        "Password expiry is disabled or exceeds {days} days; saved IAM evidence shows a console "
        "password enabled without active MFA."
    ),
    "predefined.weak_password_policy.not_configured": "No custom password policy is configured.",
    "predefined.weak_password_policy.length": "Minimum password length is below {length}.",
    "predefined.weak_password_policy.reuse": (
        "Reuse of the last {count} passwords is not prevented."
    ),
    "predefined.weak_password_policy.uppercase": "Uppercase letters are not required.",
    "predefined.weak_password_policy.lowercase": "Lowercase letters are not required.",
    "predefined.weak_password_policy.numbers": "Numbers are not required.",
    "predefined.weak_password_policy.symbols": "Symbols are not required.",
    "predefined.mfa_not_enforced.title": "MFA not enforced",
    "predefined.users_that_do_not_sign_in.title": "Users that do not sign in",
    "predefined.access_keys_not_rotated.title": "Access keys not rotated",
    "predefined.policies_attached_directly_to_users.title": "Policies attached directly to users",
    "predefined.iam.affected": "Affected:",
    "predefined.iam.user": "{user}",
    "predefined.iam.inactive_console": "{user} — console: {age}",
    "predefined.iam.inactive_key": "{user} — access key slot {slot}: {age}",
    "predefined.iam.report_key": "{user} — access key slot {slot}, issued {date}: {age}",
    "predefined.iam.listed_key": "{user} — listed access key {slot}, issued {date}: {age}",
    "predefined.iam.days": "{days} days",
    "predefined.iam.no_use": "no recorded use",
    "predefined.iam.inactivity_caveat": (
        "No recorded use does not prove a credential was never used."
    ),
    "predefined.iam.matches_found": "MFA-conditioned Deny found in saved user or group policies.",
    "predefined.iam.none_detected": (
        "No MFA-conditioned Deny found in the reviewed user or group policies."
    ),
    "predefined.iam.unknown": "MFA policy coverage is incomplete.",
    "predefined.iam.mfa_caveat": (
        "This policy evidence does not establish effective enforcement for any user."
    ),
    "predefined.iam.report_caveat": "The credential report can predate the snapshot by four hours.",
    "predefined.iam.revalidation": "The affected IAM identities or credentials changed.",
    "severity.critical": "critical",
    "severity.high": "high",
    "severity.medium": "medium",
    "severity.low": "low",
    "severity.info": "informational",
    "phase.discovery.unknown": "Unknown or unavailable phase identifier.",
    "phase.discovery.ambiguous": "Ambiguous phase identifier.",
    "phase.discovery.valid": "Valid phase identifiers:",
    "phase.catalog": "Catalog phases:",
    "phase.state.not_started": "not started",
    "phase.state.in_progress": "in progress",
    "phase.state.closed": "closed",
    "closure.question": "Close Phase {number} · {title}?",
    "closure.pending": "Pending: {required} required, {optional} optional, {proposals} undecided.",
    "closure.proposal": "{count} proposal",
    "closure.proposals": "{count} proposals",
    "closure.gap.proposals": "Undecided finding proposals",
    "closure.gap.required": "Untreated required items (declared limitations)",
    "closure.gap.optional": "Untreated optional items",
    "closure.reference": "Progress reference",
    "closure.decision": "Decision",
    "closure.close": "Close",
    "closure.keep_open": "Do not close",
    "live.question": "Authorize this AWS command{warning}? [ref {reference}]: {command}",
    "live.warning": " (reads customer content)",
    "regions.question": "Confirm the inventory's regional scope or edit the list.",
    "regions.proposed": "Proposed regions",
    "regions.reason.resources": "resources: {count}",
    "regions.reason.previous": "previously confirmed",
    **{f"regions.type.{key}": label.plural for key, label in INVENTORY_LABELS.items()},
    "capture.idle": "No capture is in progress.",
    "capture.job_missing": "No capture job found for that ID.",
    "capture.snapshots_unavailable": "No readable inventory or full snapshots.",
    "capture.inventory": "Latest inventory snapshot",
    "capture.full": "Latest full snapshot",
    "capture.snapshot": "{label}: {name} | Date: {date} | Regions: {regions} | Gaps: {gaps}",
    "capture.gaps_unknown": "unknown",
    "regions.selection": "Selection",
    "regions.none": "none",
    "regions.form": "Confirm inventory regions",
    "regions.field": "Regions",
    "regions.description": "Comma-separated AWS regions",
    "creation.question": "Create project for AWS account {account} with profile {profile}?",
    "creation.name": "Name",
    "creation.slug": "Slug",
    "creation.partition": "Partition",
    "creation.framework": "Framework",
    "logbook.phase_reopened": "At the auditor's request",
    "phase.active": "Active phase: {phase}",
    "phase.resumed": "Phase resumed. Active phase: {phase}. Required progress: {resolved}/{total}.",
    "logbook.audit_identity": (
        "Audit identity: {arn}. AWS account {account} was verified through STS "
        "before snapshot collection."
    ),
    "scribe.label.note": "note",
    "scribe.label.fact": "fact",
    "scribe.label.inference": "inference",
    "scribe.label.auditor_declaration": "auditor_declaration",
    "scribe.label.evidence_limitation": "evidence_limitation",
    "scribe.label.item_addressed": "item_addressed",
    "scribe.label.proposed_finding": "proposed_finding",
    "scribe.label.finding_discard": "finding_discard",
    "scribe.label.finding_undo_discard": "finding_undo_discard",
    "scribe.label.finding_revalidate": "finding_revalidate",
    "scribe.label.item_reopened": "item_reopened",
    "scribe.label.amendment": "amendment",
    "scribe.label.discrepancy": "discrepancy",
    "scribe.discrepancy.candidate_note": "Candidate note (not attributed to the auditor): {text}",
    "scribe.label.client_question": "client_question",
    "scribe.label.client_answer": "client_answer",
    "scribe.label.scope_decision": "scope_decision",
    "scribe.refusal.annotation": "Could not record annotation",
    "scribe.refusal.kind": "Could not record {label}",
    "scribe.refusal.item": "Could not mark {item_id} as addressed",
    "scribe.refusals.unresolved": "Unresolved scribe refusals:",
    "scribe.phase_not_in_progress": "phase {phase_id} is not in progress",
    "scribe.unknown_reason": "{detail}",
    "network_path.verdict": "Reachability verdict",
    "network_path.reachable": "reachable",
    "network_path.unreachable": "unreachable",
    "network_path.unknown": "unknown",
    "network_path.basis": "Calculated from saved rules, not tested with traffic.",
    "network_path.interfaces_only": (
        "Saved network rules only; application listeners and access policies are not evaluated."
    ),
    "network_path.ambiguous": "Ambiguous endpoint. Choose one of the candidates.",
    "network_path.no_vpc": (
        "This resource has no VPC network; access is governed by policies. "
        "No reachability verdict applies."
    ),
    "network_path.unresolved": "An endpoint could not be resolved from the saved evidence.",
    "network_path.source": "Source",
    "network_path.destination": "Destination",
    "network_path.attachment": "attributed by attachment",
    "network_path.requester": "attributed by requester",
    "network_path.inferred": "inferred attribution",
    "network_path.unattributed": "unattributed",
    "network_path.allowed": "Allowed protocols and destination ports proven by the saved rules",
    "network_path.ephemeral": (
        "TCP/UDP needs at least one common return port in 1024–65535; "
        "the client may use a different port."
    ),
    "network_path.limit": "Visibility limit",
    "network_path.internet": "Internet",
    "network_path.internet_only": "At least one endpoint must have a saved network interface.",
    "network_path.internet_acl_range": "The ACL treats part of the internet range differently.",
    "network_path.cross_account_peering": "The other account across the peering is not visible.",
    "network_path.peering": "same-account VPC peering",
    "network_path.transit_gateway": "Routing beyond the transit gateway is not visible.",
    "network_path.vpn_or_direct_connect": (
        "Routing beyond the virtual private gateway (VPN or Direct Connect) is not visible."
    ),
    "network_path.vpc_endpoint": "Routing beyond the VPC endpoint is not evaluated.",
    "network_path.appliance_route": "Forwarding by the target interface or instance is unknown.",
    "network_path.unsupported_route_target": "The route target is not covered by saved topology.",
    "network_path.wrong_route_target": "The route target cannot reach this endpoint.",
    "network_path.filtered": "filtered route",
    "network_path.internet_gateway": "internet gateway",
    "network_path.egress_only_gateway": "egress-only internet gateway",
    "network_path.egress_only_ingress": "egress-only internet gateway blocks ingress",
    "network_path.no_public_address": "no public address",
    "network_path.nat_gateway": "public NAT gateway",
    "network_path.nat_gateway_accepts_no_inbound": "NAT gateways do not accept inbound connections",
    "network_path.private_nat": "private NAT gateway cannot reach the internet",
    "network_path.nat_private_acl": "NAT subnet network ACL (private side)",
    "network_path.nat_public_acl": "NAT subnet network ACL (internet side)",
    "network_path.missing_evidence": "Required evidence is missing, ambiguous or unreadable",
    "network_path.missing_endpoint": "An endpoint is not identified in the saved evidence.",
    "network_path.missing_interface": "No usable interface for an endpoint in the saved evidence.",
    "network_path.missing_address": "No usable private IPv4 or IPv6 address in the saved evidence.",
    "network_path.same_interface": "Paths within a single interface are not evaluated.",
    "network_path.prefix_list": "Required prefix-list evidence is missing or unreadable.",
    "network_path.prefix_list_id": "Prefix list ID",
    "network_path.customer_prefix_list": "Customer prefix list",
    "network_path.aws_service": "AWS service",
    "network_path.matching_entry": "Matching entry",
    "network_path.aws_service_range": "The AWS service range has no saved IP routes to evaluate.",
    "network_path.icmp_type_code": "ICMP type/code-specific return traffic is not evaluated.",
    "network_path.no_common_address_family": "No address family common to both endpoints.",
    "network_path.source_sg": "Source security groups",
    "network_path.source_acl": "Source network ACL",
    "network_path.route": "Route table",
    "network_path.destination_acl": "Destination network ACL",
    "network_path.destination_sg": "Destination security groups",
    "network_path.destination_interface": "Destination interface",
    "network_path.allow": "allow",
    "network_path.block": "block",
    "network_path.partial": "partial",
    "network_path.forward": "forward",
    "network_path.return": "return",
    "network_path.implicit_deny": "implicit deny",
    "network_path.security_groups_not_applicable": "Security groups do not apply to this interface",
    "network_path.same_subnet": "same subnet: no route table or network ACL traversal",
    "network_path.no_matching_route": "no matching route",
    "network_path.blackhole": "blackhole route",
    "network_path.deleted_route_target": "deleted or nonexistent route target",
    "network_path.no_common_return_port": "no common return port across both network ACLs",
    "network_path.local": "local route",
    "network_path.evidence": "Evidence",
    "network_path.no_snapshot": "No current snapshot; evidence not collected.",
    "network_path.invalid_filter": (
        "Choose a protocol name or number; TCP/UDP destination ports range from 0 to 65535."
    ),
    "network_path.page_start": "Page out of range; numbering starts at 1.",
    "network_path.withheld": "Network path withheld by the privacy gate.",
    "network_path.unavailable": "Saved network path evidence is unavailable.",
}

_ES = {
    "compute.objective": (
        "Determinar qué ejecuta código en la cuenta, con qué identidad, sobre qué software "
        "y si se mantiene ese software."
    ),
    "compute.milestone": (
        "Identificar el runtime o la imagen, el rol y el estado de mantenimiento de cada "
        "carga de trabajo, y determinar la cobertura real de escaneo de vulnerabilidades."
    ),
    "compute.limits": (
        "Alcance: esta fase revisa qué se ejecuta, sobre qué software y cómo se mantiene. "
        "Los permisos de los roles se revisan en el punto 5.7; la accesibilidad desde internet, "
        "en la fase 2; y las credenciales en texto plano en la configuración de las cargas de "
        "trabajo, en el punto 7.7. Aquí no se verifican Elastic Beanstalk, App Runner, Amplify, "
        "Lightsail ni CloudFront Functions.\n"
        "Límites: AWS muestra el runtime o la imagen, no las bibliotecas ni el framework que "
        "contiene. Sin un servicio de escaneo o un inventario de SSM, no se puede ver el "
        "contenido de las instancias y los contenedores."
    ),
    "compute.script.6.1.question": (
        "¿Qué cargas de trabajo están desplegadas, en qué regiones y estados, y qué "
        "definiciones de despliegue se observaron?"
    ),
    "compute.script.6.1.why": (
        "Indicios de posible abandono ayudan a preguntar qué cargas de trabajo se siguen "
        "manteniendo y supervisando."
    ),
    "compute.script.6.1.background": (
        "Incluya instancias EC2 en cualquier estado, funciones Lambda y tareas ECS en "
        "ejecución o pendientes, sin duplicarlas, como en 5.7. Enumere aparte las plantillas "
        "de lanzamiento y las definiciones de las tareas observadas: no son cargas de trabajo. "
        "La evidencia guardada no las vincula con despliegues y no se puede determinar si "
        "están en desuso. "
        "Muestre indicios fechados: instancias detenidas con su fecha de lanzamiento, días exactos "
        "desde la última modificación de cada función sin aplicar un umbral, y clústeres ECS sin "
        "tareas en ejecución ni pendientes. Trate los indicios como observaciones, no como "
        "conclusiones sobre el mantenimiento."
    ),
    "compute.inventory.summary": "Resumen: {total} cargas de trabajo en la evidencia seleccionada.",
    "compute.inventory.by_type": "Por tipo: {counts}",
    "compute.inventory.by_region": "Por región: {counts}",
    "compute.inventory.by_state": "Por estado: {counts}",
    "compute.inventory.signals": "Indicios fechados (no conclusiones): {counts}",
    "compute.inventory.definitions": "Se enumeran aparte y no son cargas de trabajo: {counts}",
    "compute.inventory.filters": "Filtros: region, resources (identificador, nombre o ARN exacto).",
    "compute.inventory.limit": (
        "Las definiciones de tarea son referencias de las tareas observadas. La evidencia "
        "guardada no vincula las definiciones ni las plantillas de lanzamiento con despliegues "
        "y no se puede determinar si están en desuso. Los recuentos solo cubren las "
        "observaciones guardadas; la falta de cobertura no equivale a cero."
    ),
    "compute.inventory.preview": "Primeras filas (detalle completo en las páginas 2–{total}):",
    "compute.inventory.coverage": "Cobertura de evidencia: {kind} | {region} | {status}",
    "compute.inventory.no_snapshot": "No hay una captura completa verificada para el inventario.",
    "compute.inventory.no_rows": "No hay filas guardadas que coincidan con la selección.",
    "compute.inventory.filter_vpc": "Para 6.1 use region o resources, no un filtro por VPC.",
    "compute.inventory.unknown_resource": "Identificador no registrado",
    "compute.inventory.ec2": "Instancia EC2",
    "compute.inventory.lambda": "Función Lambda",
    "compute.inventory.task": "Tarea ECS",
    "compute.inventory.template": "Plantilla de lanzamiento",
    "compute.inventory.definition": "Definición de tarea observada",
    "compute.inventory.stopped_instance": "Instancia detenida",
    "compute.inventory.function_modified": "Última modificación de la función",
    "compute.inventory.empty_cluster": "Clúster sin tareas en ejecución ni pendientes",
    "compute.inventory.stopped_dates": "lanzamiento: {event}; observación: {observed}",
    "compute.inventory.observed_date": "observación: {observed}",
    "compute.inventory.modified_age": "{days} días antes de la captura del {snapshot}",
    "compute.inventory.modified_age.one": "1 día antes de la captura del {snapshot}",
    "compute.inventory.status.running": "en ejecución",
    "compute.inventory.status.pending": "pendiente",
    "compute.inventory.status.stopped": "detenida",
    "compute.inventory.status.stopping": "en detención",
    "compute.inventory.status.shutting-down": "en proceso de finalizar",
    "compute.inventory.status.terminated": "finalizada",
    "compute.inventory.status.unknown": "desconocido",
    "compute.inventory.status.collected": "Recopilada",
    "compute.inventory.status.collected_empty": "Recopilada, sin recursos",
    "compute.inventory.status.not_collected": "No recopilada",
    "compute.inventory.status.service_disabled": "Servicio deshabilitado",
    "compute.inventory.status.access_denied": "Acceso denegado",
    "compute.inventory.status.error": "Error de recopilación",
    "compute.inventory.status.unverified_source": "Fuente no verificada",
    "compute.deployment.summary": (
        "Observados: {pipelines} pipelines ({without_approval} sin aprobación manual); "
        "{projects} proyectos de compilación ({privileged} con modo privilegiado)."
    ),
    "compute.deployment.filters": (
        "Filtros: region, resources (región y nombres exactos de pipelines o proyectos)."
    ),
    "compute.deployment.limits": (
        "Límite: solo configuración guardada. Del origen se muestra el proveedor o el tipo, "
        "no el repositorio. No se verifican el historial de ejecuciones, el momento de la "
        "aprobación, la configuración aplicada al iniciar una compilación ni los vínculos "
        "con las cargas de trabajo."
    ),
    "compute.deployment.gaps": "Límite: evidencia incompleta ({statuses}).",
    "compute.deployment.no_scope": (
        "Límite: evidencia incompleta; no hay captura regional verificada."
    ),
    "compute.deployment.empty": (
        "No se recopilaron pipelines ni proyectos de compilación en este alcance."
    ),
    "compute.deployment.no_rows": "No hay filas que coincidan en la evidencia seleccionada.",
    "compute.deployment.pipeline": "Pipeline de CodePipeline",
    "compute.deployment.project": "Proyecto de CodeBuild",
    "compute.deployment.pipeline.on": "con aprobación manual",
    "compute.deployment.pipeline.off": "sin aprobación manual",
    "compute.deployment.pipeline.unknown": "estado de aprobación manual desconocido",
    "compute.deployment.project.on": "modo privilegiado activado",
    "compute.deployment.project.off": "modo privilegiado desactivado",
    "compute.deployment.project.unknown": "estado del modo privilegiado desconocido",
    "compute.deployment.unknown": "desconocido",
    "compute.deployment.row": "{service} | {region} | {name} | {status}",
    "compute.deployment.source": "Origen | {region} | {name} | {service} | {value}",
    "compute.deployment.coverage": "Cobertura | {region} | {service} | {status}",
    "compute.inventory.status.malformed": "Evidencia no válida",
    "compute.inventory.status.partial": "Evidencia parcial",
    "compute.containers.summary": (
        "Resumen: {definitions} definiciones ECS, {flagged} señaladas; {clusters} clústeres EKS "
        "({enabled} con registro, {disabled} sin registro, {unknown} sin verificar)."
    ),
    "compute.containers.filters": (
        "Filtros: region, resources (ARN exacto de la definición ECS o nombre exacto de EKS)."
    ),
    "compute.containers.limits": (
        "Límite de alcance: no se revisan los pods y reglas de acceso dentro de los clústeres. "
        "Solo se comprueban las revisiones de tareas ECS observadas en ejecución o pendientes. "
        "Aquí no se verifica el soporte de EKS."
    ),
    "compute.containers.gaps": "Límite: evidencia incompleta ({count} lecturas: {statuses}).",
    "compute.containers.no_snapshot": (
        "Límite: evidencia incompleta; no hay una captura completa verificada."
    ),
    "compute.containers.no_rows": "No hay filas que coincidan en la evidencia seleccionada.",
    "compute.containers.propose_na": (
        "Propuesta de no aplicabilidad para 6.9: no hay clústeres ECS ni EKS en el alcance "
        "confirmado."
    ),
    "compute.containers.tasks": "Tareas ECS",
    "compute.containers.tasks.absent": "sin clústeres ECS",
    "compute.containers.definitions": "Definiciones ECS",
    "compute.containers.clusters": "Clústeres EKS",
    "compute.containers.clusters.absent": "sin clústeres EKS",
    "compute.containers.coverage": "Cobertura | {region} | {kind} | {status}",
    "compute.containers.definition": "Definición ECS | {region} | {arn} | {flags}",
    "compute.containers.privileged": "contenedores privilegiados: {count}",
    "compute.containers.container": (
        "Contenedor privilegiado | {region} | {arn} | n.º {index} | {image}"
    ),
    "compute.containers.networkMode": "red del host",
    "compute.containers.pidMode": "espacio de nombres de procesos del host",
    "compute.containers.ipcMode": "espacio de nombres IPC del host",
    "compute.containers.none": "sin indicadores en los ajustes guardados",
    "compute.containers.unknown": "ajustes incompletos o no registrados",
    "compute.containers.eks": (
        "Clúster EKS | {region} | {name} | versión: {version} | registro del plano de control: "
        "{logging}"
    ),
    "compute.containers.on": "activado ({types})",
    "compute.containers.off": "desactivado",
    "compute.containers.logging_unknown": "desconocido",
    "compute.containers.finding_title": "Contenedor privilegiado o red del host",
    "compute.containers.finding_row": "{region}: {arn} — {flags}",
    "compute.runtime.ecs_image": "Imagen de contenedor ECS",
    "compute.runtime.ecs_definition": "Definición ECS",
    "compute.runtime.ecs_count": "referencias a contenedores: {count}",
    "compute.runtime.ecs_reference": "contenedor n.º {index}",
    "compute.runtime.ecs_gap": (
        "Límite: evidencia de imágenes ECS incompleta en {count} lecturas regionales."
    ),
    "compute.runtime.summary": "Resumen: {total} cargas de trabajo en la evidencia seleccionada.",
    "compute.runtime.workload_counts": "Cargas de trabajo por tipo: {counts}",
    "compute.runtime.distinct": "Versiones distintas por tipo: {counts}",
    "compute.runtime.filters": (
        "Filtros: region, runtime (nombre del runtime, ARN de capa, ID de imagen, imagen de "
        "contenedor o plataforma exactos)."
    ),
    "compute.runtime.limit": (
        "Los recuentos se limitan a las observaciones guardadas; la falta de cobertura no "
        "equivale a cero. Las cargas sin datos de runtime o imagen también se cuentan. Una "
        "función puede usar más de una capa."
    ),
    "compute.runtime.filter_only": "El filtro runtime solo se admite en 6.2.",
    "compute.runtime.filter_other": "Para 6.2 use region o runtime, no vpc ni resources.",
    "compute.runtime.no_snapshot": "No hay una captura completa verificada de runtimes.",
    "compute.runtime.lambda_runtime": "Runtime de Lambda",
    "compute.runtime.lambda_layer": "Capa de Lambda",
    "compute.runtime.ec2_image": "Imagen de EC2",
    "compute.runtime.lambda_container": "Paquete de imagen de Lambda",
    "compute.runtime.lambda_missing": "Runtime de Lambda no registrado",
    "compute.runtime.ec2_missing": "Datos incompletos de la imagen de EC2",
    "compute.runtime.container": "imagen de contenedor (contenido no visible)",
    "compute.runtime.missing": "no figura en la evidencia guardada",
    "compute.runtime.count": "cargas de trabajo: {count}",
    "compute.runtime.status": "estado de soporte: no verificado",
    "compute.runtime.source": "fuente oficial que consultar: {source}",
    "compute.runtime.group_evidence": "Evidencia de {kind}: {version}",
    "compute.runtime.package": "paquete: {value}",
    "compute.runtime.architectures": "arquitectura: {value}",
    "compute.runtime.launch": "lanzamiento: {value}",
    "compute.script.6.2.question": (
        "¿Qué tecnologías y versiones ejecuta cada carga de trabajo y cuáles son runtimes "
        "sin soporte?"
    ),
    "compute.script.6.2.why": (
        "Un runtime sin soporte ya no recibe parches de seguridad del proveedor. El inventario "
        "de runtimes permite identificar qué cargas de trabajo afecta una nueva vulnerabilidad."
    ),
    "compute.script.6.2.background": (
        "Use los runtimes, capas, tipos de paquete y arquitecturas de Lambda guardados, y los "
        "identificadores de imagen, plataformas y fechas de lanzamiento de EC2 guardados. "
        "AWS muestra el runtime o la imagen, no las bibliotecas ni el framework que contiene. "
        "Liste las imágenes de contenedores configuradas en las revisiones de ECS observadas "
        "en 6.9, no el digest que se ejecuta. De las funciones empaquetadas como imágenes "
        "solo se muestran el tipo de paquete y la "
        "arquitectura guardada. En la revisión, pida permiso cada vez antes de usar las "
        "herramientas web para consultar la fuente oficial indicada. No incluya ningún dato "
        "del cliente en ninguna consulta ni URL. Cite la URL y la fecha de consulta como "
        "referencia externa, no como evidencia de la cuenta. Si no obtiene permiso, falla la "
        "consulta o no puede determinar el estado, registre no verificado. Nunca indique que "
        "un runtime tiene soporte sin citar esa consulta. Si la fuente confirma que un runtime "
        "ya no tiene soporte, proponga un hallazgo de gravedad media con esa referencia externa "
        "y la evidencia guardada de las cargas afectadas; la referencia por sí sola no basta "
        "para aceptar el hallazgo."
    ),
    "compute.script.6.3.question": (
        "¿Qué rol tiene asignado cada función, instancia o tarea y qué cargas de trabajo "
        "comparten un rol?"
    ),
    "compute.script.6.3.why": (
        "Una carga de trabajo comprometida puede actuar con los permisos de su rol. Un rol "
        "compartido puede ampliar el impacto del incidente."
    ),
    "compute.script.6.3.background": (
        "Use phase_facts para revisar en 6.3 las asignaciones de rol y los roles compartidos de "
        "5.7 por ARN de rol exacto. Filtre por región o rol y cite la evidencia guardada de "
        "cada carga de trabajo. No vuelva a calcular las asignaciones ni infiera permisos "
        "efectivos."
    ),
    "compute.roles.summary": (
        "Resumen: {workloads}, {roles}, {shared} en la evidencia seleccionada."
    ),
    "compute.roles.workloads": "{count} cargas de trabajo con rol",
    "compute.roles.workloads.one": "{count} carga de trabajo con rol",
    "compute.roles.distinct": "{count} roles distintos",
    "compute.roles.distinct.one": "{count} rol distinto",
    "compute.roles.shared_count": "{count} roles compartidos",
    "compute.roles.shared_count.one": "{count} rol compartido",
    "compute.roles.filters": "Filtros: region, role (región o ARN de rol exactos).",
    "compute.roles.filter_only": "El filtro role solo se admite en 6.3.",
    "compute.roles.filter_other": "Para 6.3 use region o role, no vpc ni resources.",
    "compute.roles.limit": (
        "Los roles compartidos se basan en asignaciones verificadas de la evidencia seleccionada. "
        "Observar una sola carga no demuestra un uso exclusivo. Solo se cubren funciones Lambda, "
        "instancias EC2 y tareas ECS en ejecución o pendientes. Los perfiles de instancia EC2 no "
        "son roles. Los roles de ejecución de tareas ECS no cuentan como roles compartidos; las "
        "capturas antiguas pueden carecer de evidencia de ECS. La falta de cobertura no demuestra "
        "que no haya asignaciones. La configuración guardada no demuestra el uso real y los "
        "momentos de recopilación pueden variar."
    ),
    "compute.roles.role": "Rol",
    "compute.roles.shared": "compartido por las cargas observadas",
    "compute.roles.single": "una carga observada",
    "compute.roles.sharing_unverified": "uso compartido no verificado para todas las observaciones",
    "compute.roles.status.unverified": "Asignación no verificada",
    "compute.roles.status.role_unresolved": "Rol sin resolver",
    "compute.roles.status.no_profile": "Sin perfil de instancia",
    "compute.roles.status.conflicting_records": "Registros contradictorios",
    "compute.roles.status.unresolved": "Rol sin resolver",
    "compute.roles.status.no_role_configured": "Sin rol de tarea configurado",
    "compute.roles.task_limit": "Anulación: {override}; definición: {definition}",
    "compute.roles.no_snapshot": "No hay una captura completa actual.",
    "compute.roles.unverified_snapshot": (
        "No se pudo verificar el alcance de la captura completa actual."
    ),
    "compute.roles.no_link": "La captura completa actual no tiene un inventario vinculado.",
    "compute.roles.unverified_inventory": "No se pudo verificar el inventario vinculado.",
    "compute.roles.ecs_unavailable": "Inventario de tareas ECS no disponible: {reason}",
    "compute.script.6.4.question": (
        "¿Qué identidades pueden cambiar el código o la configuración de una carga de trabajo, "
        "o ejecutar comandos en ella?"
    ),
    "compute.script.6.4.why": (
        "Quien controla lo que se ejecuta puede llegar a actuar indirectamente con los permisos "
        "del rol de la carga de trabajo."
    ),
    "compute.script.6.4.background": (
        "Use phase_facts para revisar en 6.4 los permisos guardados sobre el código, la "
        "configuración y las capas compartidas de Lambda; el acceso remoto y los datos de "
        "arranque de EC2; las definiciones y la ejecución de tareas y los comandos en "
        "contenedores de ECS; y la subida de imágenes a ECR. El hecho comprueba iam:PassRole "
        "para los roles de 5.7 cuando es necesario. ecs:UpdateService no se puede evaluar por "
        "tarea porque la evidencia guardada no conserva la asociación con el servicio. Cite "
        "las filas y haga explícitos los límites sin resolver. No infiera escaladas de "
        "privilegios ni rutas de ataque."
        " ecs:ExecuteCommand se comprueba con los ARN de la tarea y su clúster observados."
        " lambda:PublishLayerVersion solo se evalúa para ARN de capa guardados de la misma"
        " cuenta y región; las demás publicaciones no se atribuyen a una función. Para ECR "
        "privado, una política ilegible es un límite, no prueba de que no haya concesiones. "
        "Revise las concesiones públicas en la fase 2 y, por separado, las concesiones a cuentas "
        "concretas y los permisos amplios de modificación, con sus condiciones. Ninguno equivale "
        "a acceso confirmado para cambiar código."
    ),
    "compute.change.summary": (
        "Identidades con permisos observados: {identities}. "
        "Cargas y repositorios revisados: {workloads}."
    ),
    "compute.change.groups": "Acciones observadas por grupo: {counts}.",
    "compute.change.filters": (
        "Filtros: region, identity, resources (región exacta; nombre, tipo/nombre o ARN de "
        "identidad; nombre, ID o ARN de carga)."
    ),
    "compute.change.filter_other": (
        "Para 6.4 use region, identity o resources, no vpc, policy ni family."
    ),
    "compute.change.scope": (
        "Los permisos se limitan a los usuarios y roles IAM guardados, a los ARN observados y a "
        "las acciones indicadas; no se evalúan solicitudes de AWS completas. Para los cambios "
        "que establecen un rol, se usan los roles de 5.7. No se evalúan políticas de sesión, "
        "RCP, permisos externos o concedidos solo por políticas de recursos, autorización del "
        "registro ECR ni vínculos entre imágenes y cargas. La ausencia de una fila no prueba "
        "la falta de acceso."
    ),
    "compute.change.evaluator_limits": (
        "Límites del evaluador: los comodines de cuenta como *2 en NotResource pueden excluir "
        "por error; NotAction con Resource no comprueba si la acción se aplica al recurso."
    ),
    "compute.change.limits_found": "Límites detectados: {limits}.",
    "compute.change.coverage_gaps": "Vacíos en la evidencia guardada: {total} (véase el detalle).",
    "compute.change.repository": "Repositorio ECR",
    "compute.change.observed": "Permiso observado",
    "compute.change.unresolved": "Sin resolver",
    "compute.change.restricted": "Restringido en las políticas guardadas",
    "compute.change.passed": "iam:PassRole requerido y satisfecho",
    "compute.change.not_required": "iam:PassRole no requerido para esta comprobación",
    "compute.change.boundary": "Límites de permisos",
    "compute.change.scp": "Políticas de control de servicios (SCP)",
    "compute.change.limit.boundary_unverified": "límite de permisos sin resolver",
    "compute.change.limit.boundary_restricted": (
        "el límite de permisos no autorizó la solicitud evaluada"
    ),
    "compute.change.limit.scp_unverified": (
        "aplicabilidad, cobertura o decisión de las SCP sin resolver"
    ),
    "compute.change.limit.scp_restricted": "un nivel de las SCP no autorizó la solicitud evaluada",
    "compute.change.limit.identity_denied": (
        "Deny explícito en una política de identidad para la solicitud evaluada"
    ),
    "compute.change.limit.iam_unavailable": "detalles de autorización de IAM no disponibles",
    "compute.change.limit.iam_partial": (
        "asignaciones de políticas de IAM incompletas o documentos ilegibles"
    ),
    "compute.change.limit.identity_unverified": "ARN de identidad guardado no verificado",
    "compute.change.limit.unknown_action": "decisión de la política sin resolver",
    "compute.change.limit.pass_unverified": "permiso iam:PassRole requerido sin resolver",
    "compute.change.limit.pass_missing": (
        "no se concedió el permiso iam:PassRole requerido para una o más solicitudes evaluadas"
    ),
    "compute.change.limit.role_unverified": "rol de 5.7 sin resolver para iam:PassRole",
    "compute.change.limit.layer_scope": (
        "ARN de capa ausente, contradictorio o ajeno a esta cuenta y región"
        " (lambda:PublishLayerVersion solo se evalúa para ARN de capa guardados de esta cuenta"
        " y región; las demás publicaciones no se atribuyen a una función)"
    ),
    "compute.change.limit.target_unverified": "ARN concreto de la carga no verificado",
    "compute.change.limit.definition_unverified": (
        "sin ARN verificado de la definición de tarea para las acciones de ECS"
    ),
    "compute.change.limit.repository_policy": (
        "política de recursos del repositorio no leída o sin resolver"
    ),
    "compute.change.limit.repository_boundary": (
        "no se evalúa el Deny con NotPrincipal del repositorio cuando hay un límite de permisos"
    ),
    "compute.change.limit.repository_restricted": (
        "la política de recursos del repositorio denegó explícitamente la solicitud evaluada"
    ),
    "compute.change.limit.service_association": (
        "ecs:UpdateService no se puede evaluar por tarea: "
        "la evidencia no conserva la asociación con el servicio"
    ),
    "compute.change.limit.registration_scope": (
        "solo para la definición de tarea guardada; las revisiones nuevas no están verificadas"
    ),
    "compute.change.limit.command_document": (
        "solo para la instancia; no se verificó la autorización sobre documentos de comandos de SSM"
    ),
    "compute.change.limit.session_document": (
        "solo para la instancia; no se verificó la autorización sobre documentos de sesión de SSM"
    ),
    "compute.script.6.5.question": (
        "¿Exigen las instancias tokens para el servicio de metadatos, está habilitado el "
        "endpoint y cuál es el límite de saltos?"
    ),
    "compute.script.6.5.why": (
        "Permitir la versión 1 aumenta el riesgo de que una solicitud inducida desde la "
        "aplicación exponga las credenciales del rol."
    ),
    "compute.script.6.5.background": (
        "Revise los ajustes efectivos de cada instancia por región. Las plantillas muestran "
        "ajustes guardados para lanzamientos futuros; no confirman qué versiones están en uso. "
        "Solo la versión predeterminada y la más reciente pueden generar el hallazgo en una "
        "plantilla. No deduzca los ajustes que falten."
    ),
    "compute.metadata.summary": (
        "Resumen: {instances} instancias, {versions} versiones de plantillas de lanzamiento."
    ),
    "compute.metadata.filters": (
        "Filtros: region, resources (ID exacto de instancia, ID o nombre de plantilla)."
    ),
    "compute.metadata.filter_other": "Para 6.5 use region y resources, no vpc.",
    "compute.metadata.instance": "Instancia efectiva",
    "compute.metadata.future": "Instancia futura",
    "compute.metadata.version": "Versión {number} ({roles})",
    "compute.metadata.default": "predeterminada",
    "compute.metadata.latest": "más reciente",
    "compute.metadata.other": "otra",
    "compute.metadata.unknown": "no disponible",
    "compute.metadata.tokens": "Tokens de metadatos: {value}",
    "compute.metadata.endpoint": "Endpoint: {value}",
    "compute.metadata.hop_limit": "Límite de saltos: {value}",
    "compute.metadata.required": "obligatorios",
    "compute.metadata.optional": "opcionales",
    "compute.metadata.enabled": "habilitado",
    "compute.metadata.disabled": "deshabilitado",
    "compute.metadata.inventory_unavailable": "Inventario de instancias no disponible",
    "compute.metadata.templates_unavailable": "Evidencia de plantillas no disponible",
    "compute.metadata.selectors_unverified": (
        "Versiones predeterminada o más reciente sin verificar"
    ),
    "compute.metadata.options_incomplete": "Opciones de metadatos incompletas",
    "compute.metadata.no_scope": "No hay un alcance regional verificado para este punto.",
    "compute.metadata.no_instances": "No hay instancias en el inventario regional verificado",
    "compute.metadata.not_applicable": (
        "Propuesta de no aplicabilidad para 6.5: no hay instancias en los inventarios "
        "regionales verificados."
    ),
    "compute.metadata.finding_title": "Se permite la versión anterior de metadatos",
    "compute.metadata.finding_description": (
        "Los ajustes guardados de las instancias o de las versiones predeterminada o más "
        "reciente de las plantillas permiten tokens opcionales, y el endpoint no consta "
        "como deshabilitado: {resources}. Los ajustes de plantilla no son la configuración "
        "efectiva de las instancias."
    ),
    "compute.script.6.6.question": (
        "¿Qué antigüedad y procedencia tienen las imágenes de máquina y de contenedor, qué se "
        "sabe de sus parches y qué repositorios permiten etiquetas mutables o escanean al subir "
        "imágenes?"
    ),
    "compute.script.6.6.why": (
        "Las imágenes de procedencia no controlada o el software base sin parches pueden "
        "introducir riesgos antes de que arranque la carga de trabajo."
    ),
    "compute.script.6.6.background": (
        "Revise la antigüedad de las imágenes de máquina en días completos al momento de la "
        "captura, su propietario, si son públicas o de Marketplace y si son visibles. La "
        "antigüedad por sí sola no es un veredicto. Revise la mutabilidad de etiquetas y el "
        "análisis al subir imágenes en cada repositorio privado de ECR, aparte de las reglas "
        "del registro (6.7). Un inventario regional completo y vacío confirma que no hay "
        "repositorios; la falta de evidencia no. En revisión manual, evalúe las claves KMS "
        "gestionadas por el cliente solo en el ámbito de datos de titulares de tarjetas "
        "declarado o si hay otro requisito explícito. Una política de ciclo de vida ilegible "
        "no es una política ausente, y su presencia no demuestra que haya imágenes sin uso. "
        "Informe de los parches solo cuando los documente un servicio de análisis o inventario "
        "de SSM. Este punto no abarca las imágenes que referencian las tareas (6.9)."
    ),
    "compute.images.summary": (
        "Resumen: {images} imágenes de máquina, {repos} repositorios, "
        "{patches} registros de parches."
    ),
    "compute.images.filters": (
        "Filtros: region, resources (ID exacto de AMI, nombre o ARN del repositorio)."
    ),
    "compute.images.filter_other": "Para 6.6 use region y resources, no vpc.",
    "compute.images.image": "Imagen de máquina",
    "compute.images.instances": "{count} instancias",
    "compute.images.age": "Antigüedad: {days} días",
    "compute.images.unknown_age": "Antigüedad: no disponible",
    "compute.images.owner": "Propietario: {owner}",
    "compute.images.public": "Pública: {value}",
    "compute.images.marketplace": "Marketplace: {value}",
    "compute.images.not_visible": "no visible",
    "compute.images.repository": "Repositorio",
    "compute.images.tag_mutability": "Etiquetas: {mode}",
    "compute.images.scan_on_push": "Análisis al subir: {value}",
    "compute.images.mutable": "mutables",
    "compute.images.immutable": "inmutables",
    "compute.images.mutable_with_exclusion": "mutables con excepciones",
    "compute.images.immutable_with_exclusion": "inmutables con excepciones mutables",
    "compute.images.yes": "sí",
    "compute.images.no": "no",
    "compute.images.unknown": "no disponible",
    "compute.images.patch": "Estado de parches",
    "compute.images.patch.installed": "instalados: {count}",
    "compute.images.patch.missing": "faltantes: {count}",
    "compute.images.patch.failed": "fallidos: {count}",
    "compute.images.patch.pending_reboot": "pendientes de reinicio: {count}",
    "compute.images.patch.security_updates": "actualizaciones de seguridad disponibles: {count}",
    "compute.images.no_patch": (
        "El estado de parches no está disponible en la evidencia guardada de esta selección."
    ),
    "compute.images.patch_scope": (
        "Los recuentos se aplican solo a las instancias "
        "identificadas en los registros de parches guardados."
    ),
    "compute.images.instance_inventory_unavailable": (
        "Procedencia de imágenes no disponible: no se recopiló el inventario de instancias"
    ),
    "compute.images.image_evidence_incomplete": (
        "La evidencia de imágenes de máquina está incompleta"
    ),
    "compute.images.no_image_ids": "No hay ID de imágenes en el inventario de instancias guardado",
    "compute.images.repository_unavailable": "La evidencia de repositorios está incompleta",
    "compute.images.regions": "{count} regiones; consulte el detalle",
    "compute.images.finding_title": "Etiquetas de imagen mutables sin análisis al subir",
    "compute.images.finding_description": (
        "Los ajustes guardados permiten etiquetas mutables sin análisis al subir imágenes: {repos}."
    ),
    "compute.script.6.7.question": (
        "¿En qué regiones y para qué tipos de recursos está activo el escaneo, qué cubre "
        "realmente, qué recursos ya no son elegibles y se escanea el código?"
    ),
    "compute.script.6.7.why": (
        "Un resultado sin hallazgos solo es significativo para los recursos que el servicio "
        "realmente escanea."
    ),
    "compute.script.6.7.background": (
        "Use phase_facts para el punto 6.7. Compare la configuración guardada de Inspector "
        "con los recuentos observados por región, tipo de recurso, tipo de escaneo y motivo del "
        "estado. Revise por separado el escaneo de código Lambda. Declare una brecha de cobertura "
        "si falta la lectura, falla o es parcial; no deduzca cobertura del estado del servicio. "
        "Use el inventario de cargas para respaldar propuestas si el escaneo está deshabilitado "
        "o inactivo. Revise el tipo de registro privado de ECR, la frecuencia de sus reglas "
        "y los filtros de repositorios solo como configuración regional: ENHANCED no implica "
        "escaneo automático; MANUAL no es automático, y las reglas filtradas no demuestran "
        "cobertura para otros repositorios. ECR Public y las reglas de caché de descarga "
        "quedan fuera de esta revisión."
    ),
    "compute.scan.summary": (
        "Pares de región y tipo: {active} activos, {off} sin escaneo o inactivos, "
        "{unknown} sin verificar; regiones con brechas de cobertura: {gaps}."
    ),
    "compute.scan.filters": "Filtros: region, resource_type (tipo de recurso exacto de Inspector).",
    "compute.scan.filter_only": "El filtro por tipo de recurso solo se admite en el punto 6.7.",
    "compute.scan.limits": (
        "Los recuentos corresponden a grupos de escaneo, no a cargas únicas. La configuración "
        "por sí sola no prueba la cobertura. Las tareas ECS no indican qué imágenes ECR "
        "son elegibles."
    ),
    "compute.scan.registry_limit": (
        "La configuración del registro privado de ECR no prueba la cobertura. ENHANCED no "
        "implica escaneo automático; consulte las frecuencias y los filtros en el detalle."
    ),
    "compute.scan.registry": "Configuración del registro privado de ECR | {region} | {detail}",
    "compute.scan.registry_type": "{scan_type}; reglas: {count}",
    "compute.scan.registry_rule": "Regla {rule}: {frequency}; filtro de repositorios: {pattern}",
    "compute.scan.registry_unfiltered": "ninguno",
    "compute.scan.registry_unknown": "configuración sin verificar",
    "compute.scan.all_disabled": (
        "Escaneo deshabilitado en todas las regiones del alcance guardado."
    ),
    "compute.scan.region_disabled": "Escaneo deshabilitado en la región seleccionada.",
    "compute.scan.unverified_snapshot": (
        "No hay una captura completa actual y verificada para la cobertura de escaneo."
    ),
    "compute.scan.no_rows": "Ninguna fila de cobertura de escaneo coincide con la selección.",
    "compute.scan.gap": "Brecha de cobertura | {region} | {reason}",
    "compute.scan.missing": "cobertura sin recolectar (incluye capturas anteriores)",
    "compute.scan.failed": "la lectura de cobertura falló o es incompleta o inválida",
    "compute.scan.account_unknown": "estado de cuenta correspondiente de Inspector sin verificar",
    "compute.scan.type": (
        "Tipo de recurso | {region} | {resource_type} | {status} | configuración: {configured}"
    ),
    "compute.scan.code": "Escaneo de código Lambda: {state} | {region}",
    "compute.scan.group": (
        "Grupo de escaneo | {region} | {resource_type} | {scan_type} | {status} | {reason} "
        "| recuento: {count}"
    ),
    "compute.scan.active": "activo",
    "compute.scan.inactive": "inactivo",
    "compute.scan.not_scanned": "sin escaneo",
    "compute.scan.unverified": "actividad sin verificar",
    "compute.scan.conflicting": "la configuración contradice la cobertura observada",
    "compute.scan.state.ENABLED": "activo",
    "compute.scan.state.DISABLED": "deshabilitado",
    "compute.scan.state.ENABLING": "en proceso de habilitación",
    "compute.scan.state.DISABLING": "en proceso de deshabilitación",
    "compute.scan.state.SUSPENDING": "en proceso de suspensión",
    "compute.scan.state.SUSPENDED": "suspendido",
    "compute.scan.state.unknown": "sin verificar",
    "compute.scan.scan.ACTIVE": "activo",
    "compute.scan.scan.INACTIVE": "inactivo",
    "compute.scan.scan.unknown": "estado sin verificar",
    "compute.scan.ineligible": "Ya no elegible",
    "compute.scan.finding_title": "Escaneo deshabilitado donde hay cargas elegibles",
    "compute.scan.finding_row": (
        "{region} | {resource_type} | Escaneo deshabilitado o inactivo; "
        "cargas potencialmente elegibles en el inventario guardado: {count}."
    ),
    "compute.vulns.limits_summary_one": (
        "Límites: {count} región sin resultados de escaneo completos; "
        "los ceros no indican un resultado limpio."
    ),
    "compute.vulns.limits_summary_many": (
        "Límites: {count} regiones sin resultados de escaneo completos; "
        "los ceros no indican un resultado limpio."
    ),
    "compute.vulns.limits_by_kind": "Por tipo: {kinds}",
    "compute.vulns.summary": "Hallazgos abiertos por severidad: {counts}.",
    "compute.vulns.filters": (
        "Filtros: region, severity, resource_type, exposure (valores exactos)."
    ),
    "compute.vulns.filter_only": "El filtro por severidad solo se admite en el punto 6.8.",
    "compute.vulns.exposure.filter_only": (
        "El filtro de exposición solo se admite en el punto 6.8."
    ),
    "compute.vulns.limit": (
        "La exposición a internet se deriva de la evidencia guardada de la fase 2: expuesto, "
        "sin exposición mostrada o desconocido; «desconocido» nunca significa «sin exposición». "
        "Un resultado limpio solo se aplica donde el escaneo está activo y la cobertura es "
        "completa. Los recuentos de ECR para la imagen más reciente no sustituyen los "
        "hallazgos abiertos de Inspector."
    ),
    "compute.vulns.exposure_basis": (
        "Los recursos expuestos van primero según la evidencia guardada de la fase 2; "
        "«desconocido» nunca significa «sin exposición»."
    ),
    "compute.vulns.exposed_count": ("Hallazgos en recursos expuestos a internet: {count}."),
    "compute.vulns.unverified_snapshot": (
        "No hay una captura completa actual y verificada para los hallazgos abiertos."
    ),
    "compute.vulns.no_rows": "Ningún hallazgo abierto coincide con la selección.",
    "compute.vulns.limitation": "Límite | {region} | {reason}",
    "compute.vulns.reason.missing": (
        "hallazgos abiertos sin recolectar (incluye capturas anteriores)"
    ),
    "compute.vulns.reason.failed": "la lectura de hallazgos abiertos falló o es inválida",
    "compute.vulns.reason.coverage_missing": ("falta la evidencia de cobertura de escaneo"),
    "compute.vulns.reason.coverage_failed": (
        "la lectura de cobertura de escaneo falló o es incompleta"
    ),
    "compute.vulns.reason.coverage_account_unknown": (
        "estado de cuenta correspondiente de Inspector sin verificar"
    ),
    "compute.vulns.reason.scanning_disabled": (
        "Inspector deshabilitado; sin escaneo en esta región"
    ),
    "compute.vulns.reason.scanning_inactive": (
        "escaneo inactivo para los tipos de recurso cubiertos"
    ),
    "compute.vulns.reason.coverage_unverified": "actividad de escaneo sin verificar",
    "compute.vulns.reason.partial": (
        "cobertura parcial; la lista de hallazgos puede estar incompleta"
    ),
    "compute.vulns.row": (
        "Hallazgo abierto | {region} | {severity} | {exposure} | {resource_type} | "
        "{resource_id} | {detail}"
    ),
    "compute.vulns.exposure.exposed": "expuesto",
    "compute.vulns.exposure.not_shown": "sin exposición mostrada",
    "compute.vulns.exposure.unknown": "desconocido",
    "compute.vulns.severity.CRITICAL": "crítico",
    "compute.vulns.severity.HIGH": "alto",
    "compute.vulns.severity.MEDIUM": "medio",
    "compute.vulns.severity.LOW": "bajo",
    "compute.vulns.severity.INFORMATIONAL": "informativo",
    "compute.vulns.severity.UNTRIAGED": "sin clasificar",
    "compute.vulns.none": (
        "Sin hallazgos abiertos en la evidencia guardada para los tipos de recurso cubiertos."
    ),
    "compute.vulns.finding_title": "Vulnerabilidades críticas o altas abiertas",
    "compute.vulns.finding_row": (
        "{region} | {severity} | {exposure} | {resource_type} | {resource_id} | {detail}."
    ),
    "compute.script.6.8.question": (
        "¿Qué hallazgos siguen abiertos, con qué severidad y cuáles afectan a recursos expuestos "
        "a internet?"
    ),
    "compute.script.6.8.why": (
        "Los hallazgos abiertos son riesgos conocidos; dé prioridad a los críticos y altos en "
        "recursos expuestos a internet."
    ),
    "compute.script.6.8.background": (
        "Use phase_facts para el punto 6.8. Revise los hallazgos abiertos de Inspector "
        "ordenados por exposición a internet y severidad — los recursos expuestos primero — "
        "y cite la evidencia de cada fila. Cada fila deriva su estado de exposición "
        "(expuesto, sin exposición mostrada o desconocido) de la evidencia guardada de la "
        "fase 2; «desconocido» nunca significa «sin exposición». Registre un límite cuando "
        "el escaneo esté deshabilitado, inactivo o cubra parcialmente, o cuando falte o "
        "falle la evidencia; nunca afirme «sin vulnerabilidades» sin escaneo activo y "
        "cobertura completa. Los recuentos de ECR para la imagen más reciente de un "
        "repositorio con escaneo al subir imágenes no sustituyen los hallazgos abiertos de "
        "Inspector. Un escaneo ausente o fallido no es un resultado limpio. No se descargan "
        "las capas de las imágenes ni se inspeccionan en busca de secretos."
    ),
    "compute.script.6.9.question": (
        "¿Qué definiciones de tareas ECS incluyen contenedores privilegiados o usan la red o "
        "los espacios de nombres de procesos o IPC del host? ¿Qué versiones de EKS y registros "
        "del plano de control se usan?"
    ),
    "compute.script.6.9.why": (
        "Un contenedor privilegiado puede dar acceso al nodo. La versión del clúster y los "
        "registros del plano de control importan para el soporte y la detección."
    ),
    "compute.script.6.9.background": (
        "Use phase_facts para el punto 6.9 y revise las definiciones guardadas de tareas ECS "
        "en ejecución o pendientes. Señale los contenedores privilegiados, la red y los espacios "
        "de nombres de procesos e IPC del host. Muestre la versión de cada clúster EKS y los "
        "tipos de registro del plano de control activados. Compruebe el soporte como en 6.2. "
        "Los pods y reglas de acceso dentro de los clústeres quedan fuera de la revisión. "
        "Una lectura ausente o incompleta es un límite, no un resultado limpio. Proponga que "
        "el punto no aplica solo si los listados guardados confirman que no hay clústeres ECS "
        "ni EKS en el alcance."
    ),
    "compute.script.6.10.question": (
        "¿De dónde viene el código desplegado, qué pipelines carecen de aprobación manual y qué "
        "compilaciones se ejecutan con privilegios?"
    ),
    "compute.script.6.10.why": "Quien controla el despliegue controla lo que se ejecuta.",
    "compute.script.6.10.background": (
        "Use phase_facts para el punto 6.10. Revise las aprobaciones manuales configuradas en "
        "CodePipeline y el modo privilegiado en los proyectos de CodeBuild. Del origen del "
        "código, muestre solo el proveedor o el tipo. No se verifican el historial de ejecuciones, "
        "el momento de la aprobación, la configuración aplicada al iniciar una compilación ni "
        "los vínculos con las cargas de trabajo. Si falta evidencia, registre un límite, no un "
        "resultado limpio. Muestre las observaciones sin proponer hallazgos predefinidos."
    ),
    "compute.script.6.11.question": (
        "¿Se accede a las instancias mediante un gestor de sesiones o claves SSH? ¿Hay pares "
        "de claves antiguos?"
    ),
    "compute.script.6.11.why": (
        "Los pares de claves SSH no caducan ni proporcionan por sí solos un registro central "
        "de auditoría."
    ),
    "compute.script.6.11.background": (
        "Use phase_facts para 6.11 y revise el registro en SSM y su estado de ping junto con el "
        "nombre de la clave de lanzamiento. Revise la fecha de creación o importación y la "
        "antigüedad de los pares regionales de EC2: 90 días o más son motivo de revisión, no un "
        "hallazgo. Un nombre sin referencias no demuestra que la clave no se use. Estos ajustes "
        "no demuestran un inicio de sesión, acceso efectivo ni qué claves están instaladas en "
        "el sistema operativo. SSM no lista instancias detenidas o finalizadas. Trate las "
        "lagunas como límites y proponga no aplicabilidad solo si el inventario confirma que no "
        "hay instancias en el alcance."
    ),
    "compute.access.summary": (
        "Observación: {instances} instancias; {keys} pares de claves EC2; {old} pares antiguos."
    ),
    "compute.access.breakdown": "Indicadores por instancia: {counts}.",
    "compute.access.filters": (
        "Filtros: region, resources (ID exacto de instancia o nombre exacto de par de claves EC2)."
    ),
    "compute.access.limits": (
        "Límites: esta evidencia no demuestra un inicio de sesión, acceso efectivo ni qué claves "
        "están instaladas en el sistema operativo. SSM no lista instancias detenidas o "
        "finalizadas. Un nombre sin referencias no demuestra desuso. La antigüedad se mide "
        "desde la creación o importación en EC2. Revise las claves de {days} días o más; "
        "la antigüedad no es un hallazgo."
    ),
    "compute.access.no_scope": "Límite: no hay un alcance verificado que coincida.",
    "compute.access.incomplete": "Límite: evidencia incompleta; consulte los detalles.",
    "compute.access.inventory_unavailable": "Inventario de instancias no disponible",
    "compute.access.ssm_unavailable": "Evidencia de SSM no disponible",
    "compute.access.inventory_mismatch": "SSM lista instancias que no figuran en el inventario",
    "compute.access.keys_unavailable": "Inventario de pares de claves EC2 no disponible",
    "compute.access.key_names_incomplete": "Nombres de claves de lanzamiento sin verificar",
    "compute.access.ssm_incomplete": "Registro o ping de SSM sin verificar para algunas instancias",
    "compute.access.age_unknown": "Antigüedad no verificada para algunos pares de claves",
    "compute.access.not_applicable": (
        "Propuesta de no aplicabilidad para 6.11: no hay instancias en los inventarios "
        "regionales verificados."
    ),
    "compute.access.no_instances": "No hay instancias en el inventario verificado",
    "compute.access.no_keys": "No hay pares de claves EC2 en el listado guardado",
    "compute.access.instance": (
        "Instancia | {region} | {resource} | {indicator} | SSM: {ssm} | Ping: {ping} "
        "| Clave de lanzamiento: {key}"
    ),
    "compute.access.key_pair": (
        "Par de claves | {region} | {name} | Creación o importación: {created} "
        "| Antigüedad: {age} | {usage}"
    ),
    "compute.access.ssm_only": "solo SSM",
    "compute.access.key_only": "solo par de claves",
    "compute.access.both": "ambos",
    "compute.access.neither": "ningún indicador",
    "compute.access.listed": "figura como administrada",
    "compute.access.not_listed": "no figura",
    "compute.access.Online": "en línea",
    "compute.access.ConnectionLost": "conexión perdida",
    "compute.access.Inactive": "inactiva",
    "compute.access.unknown": "desconocido",
    "compute.access.none": "ninguna",
    "compute.access.age": "{days} días",
    "compute.access.old": "antiguo",
    "compute.access.referenced": "nombre referenciado por una clave de lanzamiento",
    "compute.access.unreferenced": "sin referencia en las instancias",
    "compute.access.usage_unknown": "referencias de instancias desconocidas",
    "exposure.objective": (
        "Determinar qué se puede alcanzar desde internet, por qué ruta "
        "y qué recursos pueden salir a internet."
    ),
    "exposure.milestone": (
        "Identificar cada punto de entrada público y su cadena (entrada → filtrado → recurso), "
        "distinguiendo la exposición efectiva de la aparente."
    ),
    "exposure.limits": (
        "Solo evidencia guardada. Los hechos automatizados cubren 2.1–2.5 para direcciones "
        "públicas e interfaces; no se probó tráfico. No se verificaron los listeners ni las "
        "demás superficies de entrada. Los puntos 2.2, 2.3 y 2.13 se centran en internet; "
        "la fase 3 cubre el tráfico interno."
    ),
    "exposure.script.2.1.question": (
        "¿Qué recursos tienen una dirección o nombre público y cuáles son alcanzables?"
    ),
    "exposure.script.2.1.why": (
        "El inventario indica dónde iniciar la revisión sin asumir que una dirección pública "
        "prueba la alcanzabilidad."
    ),
    "exposure.script.2.1.background": (
        "Catálogo de superficies de exposición (no exhaustivo). "
        "Registre en la bitácora las superficies no verificadas.\n"
        "- Direcciones públicas (2.1, 2.4): instancias EC2 con IP pública o Elastic IP, "
        "interfaces de red e interfaces de tareas ECS con IP pública. Revisadas con evidencia "
        "guardada.\n"
        "- Balanceo (2.1, 2.11): Application, Network y Classic Load Balancers; Global "
        "Accelerator (solo listado). No verificado aquí.\n"
        "- Perímetro y API (2.1, 2.7): CloudFront, API Gateway (REST, HTTP, WebSocket), URL de "
        "funciones Lambda y AppSync. No verificado aquí.\n"
        "- Plataformas de aplicaciones gestionadas (2.1): Elastic Beanstalk, App Runner, "
        "Amplify y Lightsail. No verificadas aquí; su revisión detallada es una extensión "
        "compartida con la fase 6.\n"
        "- Almacenamiento (2.6): políticas y ACL de S3, Block Public Access, sitios web y "
        "puntos de acceso. No verificado aquí.\n"
        "- Copias e imágenes (2.6): instantáneas de EBS y RDS, AMI y repositorios ECR. "
        "No verificado aquí.\n"
        "- Bases de datos (2.8): RDS y Aurora; Redshift, OpenSearch, DocumentDB y Neptune "
        "son extensiones. No verificadas aquí.\n"
        "- Contenedores (2.8): puntos de conexión públicos de la API de EKS. No verificados aquí.\n"
        "- Otros servicios gestionados (2.8): MSK, Amazon MQ, EMR, SageMaker, Transfer Family "
        "y DMS son extensiones.\n"
        "- Políticas de recursos (2.9): SQS, SNS, Lambda, KMS, Secrets Manager, EFS, DynamoDB "
        "y EventBridge mediante Access Analyzer. La lectura directa de políticas es una "
        "extensión. No verificadas aquí.\n"
        "- Identidad de usuarios finales (2.7): el registro abierto en Cognito es una extensión.\n"
        "- DNS (2.1, 2.14): zonas y registros de Route 53. No verificados aquí.\n"
        "- Certificados (2.12): ACM. No verificados aquí."
    ),
    "exposure.script.2.2.question": (
        "¿Qué reglas de entrada están abiertas a 0.0.0.0/0 o ::/0, "
        "en qué puertos y para qué recursos?"
    ),
    "exposure.script.2.2.why": (
        "Un grupo abierto sin asociaciones no expone nada; "
        "una regla abierta en un grupo asociado es solo un indicio."
    ),
    "exposure.script.2.3.question": (
        "¿Qué subredes tienen ruta a una puerta de enlace de internet y qué reglas ordenadas "
        "de ACL afectan al tráfico de internet?"
    ),
    "exposure.script.2.3.why": (
        "Un permiso anterior puede anular una denegación posterior; "
        "el nombre de una subred no prueba que exista una ruta."
    ),
    "exposure.script.2.4.question": (
        "¿Qué recursos son alcanzables al considerar juntos dirección pública, ruta, "
        "ACL de red y grupo de seguridad?"
    ),
    "exposure.script.2.4.why": (
        "Una regla amplia o una dirección pública por sí sola no demuestra una ruta desde internet."
    ),
    "exposure.script.2.5.question": "¿Qué puertos de administración y datos son alcanzables?",
    "exposure.script.2.5.why": (
        "Los puertos alcanzables de administración remota y bases de datos deben revisarse primero."
    ),
    "exposure.script.2.6.question": (
        "¿Qué buckets, instantáneas, imágenes de máquina "
        "y repositorios de contenedores son públicos?"
    ),
    "exposure.script.2.6.why": "Se puede acceder a los datos sin una ruta de red hacia una VPC.",
    "exposure.script.2.7.question": (
        "¿Qué rutas de API y URL de funciones aceptan solicitudes sin autenticación?"
    ),
    "exposure.script.2.7.why": (
        "Un cliente anónimo puede invocar código con los permisos del rol de la carga de trabajo."
    ),
    "exposure.script.2.8.question": (
        "¿Qué bases de datos y puntos de conexión gestionados son públicos o alcanzables, "
        "incluido el punto de administración de EKS?"
    ),
    "exposure.script.2.8.why": (
        "Una configuración pública puede exponer datos de producción o acceso administrativo."
    ),
    "exposure.script.2.9.question": (
        "¿Qué políticas de recursos conceden acceso público o externo según Access Analyzer?"
    ),
    "exposure.script.2.9.why": (
        "Una política de recurso puede conceder acceso sin pasar por un grupo de seguridad."
    ),
    "exposure.script.2.9.background": (
        "Declare un límite de visibilidad si no hay ningún analizador activo."
    ),
    "exposure.script.2.10.question": (
        "¿Qué entradas usan CloudFront o WAF y se puede alcanzar el origen sin esos controles?"
    ),
    "exposure.script.2.10.why": "La protección puede ser ineficaz si el origen es alcanzable.",
    "exposure.script.2.10.background": (
        "Sin CloudFront o WAF, registre una observación o un hallazgo; "
        "no marque el punto como no aplicable."
    ),
    "exposure.script.2.11.question": (
        "¿Qué versiones TLS y suites criptográficas aceptan los balanceadores, CloudFront "
        "y API Gateway?"
    ),
    "exposure.script.2.11.why": "TLS obsoleto afecta al tráfico del punto de entrada.",
    "exposure.script.2.12.question": (
        "¿Qué certificados ACM están caducados, próximos a caducar, importados, huérfanos, "
        "son débiles o usan comodines?"
    ),
    "exposure.script.2.12.why": (
        "La caducidad puede interrumpir el servicio; los certificados importados no se "
        "renuevan automáticamente."
    ),
    "exposure.script.2.13.question": (
        "¿Restringen la salida a internet las reglas, las rutas, NAT "
        "y los puntos de conexión privados?"
    ),
    "exposure.script.2.13.why": (
        "Sin restricciones de salida, un componente comprometido puede enviar datos al exterior."
    ),
    "exposure.script.2.14.question": (
        "¿Qué registros DNS apuntan a recursos de esta cuenta que ya no aparecen en la captura?"
    ),
    "exposure.script.2.14.why": (
        "Un registro huérfano puede permitir la suplantación de un subdominio."
    ),
    "exposure.counts": (
        "Exposición efectiva: {effective}; con puertos de administración o datos: {priority}; "
        "exposición aparente: {apparent}."
    ),
    "exposure.counts.2.2": "Reglas de entrada abiertas: {open_group}; sin asociaciones: {none}.",
    "exposure.counts.2.3": (
        "Subredes públicas: {public_subnet}; denegaciones de ACL anuladas: {internet_acl_shadow}."
    ),
    "exposure.watched": "Listas fijas de puertos — Administración: {admin}; datos: {data}.",
    "exposure.missing": "{region}: fuentes ausentes o ilegibles: {keys}.",
    "exposure.nacl_basis": (
        "Las reglas de ACL se evalúan por número; se deniega el tráfico que no coincide."
    ),
    "exposure.not_applicable": (
        "Se propone no aplicable para 2.5: no hay instancias ni interfaces con una "
        "dirección pública en las regiones confirmadas. La decisión corresponde al auditor."
    ),
    "exposure.effective": "Exposición efectiva",
    "exposure.apparent": "Exposición aparente",
    "exposure.none": "No expone nada: sin asociaciones",
    "exposure.not_evaluated": "sin evaluar",
    "exposure.kind.data": "datos",
    "exposure.kind.compute": "cómputo",
    "exposure.kind.edge": "perímetro",
    "exposure.resource": (
        "{resource} ({resource_kind}, {region}): {exposure}. Direcciones públicas: {addresses}. "
        "Alcanzables: {allowed}. Administración: {admin}; datos: {data}."
    ),
    "exposure.interface": (
        "{resource} / {interface} ({region}, {subnet}): {verdict}. "
        "Posibles direcciones públicas: {addresses}; asignaciones de Elastic IP: {elastic_ips}. "
        "Alcanzables: {allowed}."
    ),
    "exposure.decision": "{interface}: {layer} — {decision}; {rules}.",
    "exposure.open_group": (
        "{group} / {rule} ({region}): {selector}, protocolo {protocol}, puertos {ports}. "
        "Interfaces asociadas: {attachments}. {exposure}."
    ),
    "exposure.group_attachment": (
        "{group} / {rule} ({region}): asociado a {resource} mediante {interface}."
    ),
    "exposure.public_subnet": (
        "{subnet} ({region}, {vpc}): pública mediante {table}; ACL de red: {acl}."
    ),
    "exposure.internet_acl_rule": (
        "{acl} / {subnet} ({region}): regla {rule} {direction} {action} {cidr}; "
        "protocolo {protocol}, puertos {ports}."
    ),
    "exposure.internet_acl_shadow": (
        "{acl} / {subnet} ({region}): el permiso {allow} anula la denegación {deny} "
        "de IPv{version} ({direction})."
    ),
    "exposure.finding_entity": "{resource} ({region}): puertos alcanzables {ports}.",
    "exposure.balancer_scope": (
        "Balanceadores: cálculo a partir de los listeners y las reglas de red guardados. "
        "La ruta hacia los destinos parte de las interfaces del balanceador; no verifica "
        "el enrutamiento de solicitudes, la conservación de la IP del cliente, "
        "la selección de zona ni el estado de los destinos."
    ),
    "exposure.load_balancer": (
        "{resource} ({balancer_type}, {region}): {public}; {exposure}. "
        "Nombre DNS: {dns}. Puertos alcanzables de los listeners: {allowed}."
    ),
    "exposure.lb_public": "Punto de entrada público",
    "exposure.lb_internal": "Interno, no público",
    "exposure.lb_scheme_unknown": "Carácter público desconocido",
    "exposure.lb_none": "Sin exposición a internet",
    "exposure.listener_label": "{listener} ({protocol}/{port})",
    "exposure.front_leg": "Internet → balanceador, listener {listener}",
    "exposure.target_leg": (
        "Balanceador → destino {target} ({protocol}/{port}), listener {listener}"
    ),
    "exposure.leg_verdict": "{leg}: {verdict}.",
    "exposure.lb_decision": (
        "{leg}; {source} → {destination} ({protocol}): {layer} — {decision}; {rules}."
    ),
    "exposure.targets_reachable": "{listener}: punto de entrada y al menos un destino alcanzables.",
    "exposure.targets_not_reachable": (
        "Punto de entrada alcanzable, destinos no alcanzables: {listener}."
    ),
    "exposure.targets_unknown": (
        "Punto de entrada alcanzable, alcanzabilidad de destinos desconocida: {listener}."
    ),
    "exposure.target_gap": "{listener}: evidencia de destinos o de reenvío incompleta.",
    "exposure.effective_target": "{leg}: exposición efectiva mediante este listener.",
    "exposure.counts.2.11": (
        "Listeners cifrados: {listener_tls}; TLS obsoleto: {obsolete}; desconocidos: {unknown}."
    ),
    "exposure.tls_scope": (
        "Este hecho abarca los listeners de balanceadores. "
        "Los conjuntos de cifrado se enumeran sin calificarlos."
    ),
    "exposure.tls_gap": "{resource} ({region}): evidencia de listeners ausente o ilegible.",
    "exposure.listener_tls": (
        "{resource} ({region}), listener {listener} ({protocol}/{port}): {status}. "
        "Política: {policies}. Protocolos aceptados: {protocols}."
    ),
    "exposure.tls_obsolete": "Acepta TLS obsoleto",
    "exposure.tls_modern": "Solo TLS 1.2 o posterior en la política guardada",
    "exposure.tls_unknown": "Protocolos aceptados desconocidos",
    "exposure.ciphers": "{listener} — conjuntos de cifrado: {entries}.",
    "exposure.certificates": "{listener} — ARN de certificados: {entries}.",
    "exposure.certificates_gap": "{listener}: lista de certificados ausente o ilegible.",
    "exposure.tls_finding_entity": (
        "{resource} ({region}), listener {listener}: acepta {protocols}."
    ),
    "exposure.storage.counts": (
        "Recursos públicos: {public}; compartidos con cuentas específicas: {shared_accounts}; "
        "desconocidos: {unknown}; sitios web habilitados: {websites}; "
        "puntos de acceso: {access_points}."
    ),
    "exposure.storage.scope": (
        "Se basa en políticas, permisos y configuración de uso compartido guardados, "
        "no en pruebas de acceso. El alojamiento web y la configuración del punto de acceso "
        "por sí solos no demuestran acceso público. RestrictPublicBuckets bloquea el acceso "
        "público que ya concede la política; IgnorePublicAcls ignora los permisos públicos "
        "existentes de la ACL."
    ),
    "exposure.storage.preventive_flag": "{flag} (solo preventivo)",
    "exposure.storage.entity": "{resource} ({kind}, {region}): {status}.",
    "exposure.storage.bucket_settings": (
        "{resource} — Política: {policy}; ACL: {acl}. Opciones activas de bloqueo del acceso "
        "público — cuenta: {account}; bucket: {bucket}. Alojamiento web: {website}."
    ),
    "exposure.storage.point_settings": (
        "{resource} — Bucket: {bucket}; origen de red: {origin}. "
        "Opciones activas de bloqueo del acceso público del punto de acceso: {block}."
    ),
    "exposure.storage.shares": (
        "{resource} ({region}) — Compartido con las cuentas de AWS: {accounts}."
    ),
    "exposure.storage.s3_bucket": "Bucket de S3",
    "exposure.storage.access_point": "Punto de acceso de S3",
    "exposure.storage.ebs_snapshot": "Instantánea de EBS",
    "exposure.storage.ami": "AMI",
    "exposure.storage.rds_snapshot": "Instantánea de instancia de RDS",
    "exposure.storage.cluster_snapshot": "Instantánea de clúster de RDS",
    "exposure.storage.ecr_repository": "Repositorio de ECR",
    "exposure.storage.public": "acceso público",
    "exposure.storage.not_public": "sin acceso público",
    "exposure.storage.unknown": "acceso público desconocido",
    "exposure.storage.settings_only": "solo configuración",
    "exposure.storage.origin.Internet": "Internet",
    "exposure.storage.origin.VPC": "VPC",
    "exposure.storage.origin.None": "desconocido",
    "exposure.storage.website.True": "habilitado",
    "exposure.storage.website.False": "no habilitado",
    "exposure.storage.website.None": "desconocido",
    "exposure.storage.grant.yes": "concede acceso público",
    "exposure.storage.grant.no": "no concede acceso público",
    "exposure.storage.grant.unknown": "desconocido",
    "exposure.api.counts": (
        "Sin autenticación: {unauthenticated}; restringidos por la política de recursos: "
        "{restricted}; desconocidos: {unknown}; privados: {private}; punto de acceso "
        "predeterminado deshabilitado: {disabled}; "
        "configuraciones de AppSync: {settings_only}; "
        "verificaciones previas de CORS: {cors_preflight}."
    ),
    "exposure.api.scope": (
        "Solo configuración guardada: no se verifican despliegues, dominios personalizados, "
        "políticas de recursos de Lambda ni invocaciones reales. Se listan los tipos de "
        "autenticación de AppSync sin emitir un juicio."
    ),
    "exposure.api.entry_counts": (
        "Configuraciones de API y URL de funciones listadas: {count}. "
        "Los puntos de entrada públicos solo indican exposición aparente."
    ),
    "exposure.api.entry": "{resource} ({surface}, {region}): {status}; {exposure}.",
    "exposure.api.route": "{resource} ({surface}, {region}): {status}; destino: {target}.",
    "exposure.api.appsync_auth": "{resource} (AppSync, {region}): tipos de autenticación: {auth}.",
    "exposure.api.finding_entity": (
        "{resource} ({region}): configurado sin autenticación; destino: {target}."
    ),
    "exposure.api.no_public_endpoint": "sin exposición a través de este punto de acceso",
    "exposure.api.surface.rest": "API Gateway REST",
    "exposure.api.surface.http": "API Gateway HTTP",
    "exposure.api.surface.websocket": "API Gateway WebSocket",
    "exposure.api.surface.lambda": "URL de función Lambda",
    "exposure.api.surface.appsync": "AppSync",
    "exposure.api.status.public": "punto de entrada público",
    "exposure.api.status.unauthenticated": "configurado sin autenticación",
    "exposure.api.status.cors_preflight": "verificación previa de CORS",
    "exposure.api.status.restricted": "restringido por la política de recursos",
    "exposure.api.status.private": "privado, no público",
    "exposure.api.status.disabled": "punto de acceso execute-api predeterminado deshabilitado",
    "exposure.api.status.unknown": "estado desconocido",
    "exposure.api.status.settings_only": "solo configuración",
    "predefined.unauthenticated_api_or_function_url.title": (
        "Ruta de API o URL de función sin autenticación"
    ),
    "exposure.managed.counts": (
        "Bases de datos: {effective} con exposición efectiva, {apparent} con exposición aparente. "
        "Puntos de acceso públicos de EKS: {world_open} permiten 0.0.0.0/0, "
        "{public_endpoint} restantes."
    ),
    "exposure.managed.eks_scope": (
        "Solo configuración del punto de acceso de EKS; no demuestra alcanzabilidad "
        "ni acceso a Kubernetes."
    ),
    "exposure.managed.not_applicable": (
        "Se propone no aplicable para 2.8: no hay instancias ni clústeres de RDS o Aurora "
        "ni clústeres de EKS en las regiones confirmadas."
    ),
    "exposure.managed.database": (
        "{resource} ({region}, {engine}, TCP {port}): {status} — {reason}. "
        "Interfaces: {interfaces}."
    ),
    "exposure.managed.database_path": "{resource} por {interface}: {verdict} — {reasons}.",
    "exposure.managed.attribution.requester": (
        "{resource} por {interface}: atribución por ARN del solicitante."
    ),
    "exposure.managed.attribution.inferred": (
        "{resource} por {interface}: Atribución inferida. "
        "Coinciden la VPC {vpc} y la subred {subnet} del grupo de subredes de BD."
    ),
    "exposure.managed.attribution.inferred_ambiguous": (
        "{resource} por {interface}: Atribución inferida ambigua. "
        "Coinciden la VPC {vpc} y la subred {subnet} del grupo de subredes de BD."
    ),
    "exposure.managed.attribution.groups": (
        "{resource} por {interface}: conjunto de grupos de seguridad idéntico: {names}."
    ),
    "exposure.managed.attribution.other_candidates": (
        "{resource} por {interface}: Otras instancias candidatas: {names}."
    ),
    "exposure.managed.reason.reachable": (
        "alcanzable desde internet por el puerto del punto de acceso de la base de datos"
    ),
    "exposure.managed.reason.unreachable": (
        "el acceso público está habilitado, pero la ruta guardada bloquea el acceso"
    ),
    "exposure.managed.reason.unknown": (
        "el acceso público está habilitado, pero no se pudo determinar la alcanzabilidad"
    ),
    "exposure.managed.reason.unattributed": (
        "el acceso público está habilitado, pero no hay una interfaz atribuible"
    ),
    "exposure.managed.reason.port_missing": (
        "el acceso público está habilitado, pero el puerto del punto de acceso no se guardó"
    ),
    "exposure.managed.eks": (
        "EKS {resource} ({region}, VPC {vpc}): {status}; acceso privado {private}."
    ),
    "exposure.managed.cidrs": "{resource} — CIDR permitidos: {cidrs}.",
    "exposure.managed.world_open": "el punto de acceso público permite 0.0.0.0/0",
    "exposure.managed.public_endpoint": "punto de acceso público habilitado",
    "exposure.managed.enabled": "habilitado",
    "exposure.managed.disabled": "deshabilitado",
    "exposure.policy.counts": (
        "Hallazgos activos de acceso externo guardados: {findings} en {resources} recursos."
    ),
    "exposure.policy.analyzers_missing": (
        "Limitación declarada ({region}): no se pudo verificar el estado de Access Analyzer "
        "con la evidencia guardada."
    ),
    "exposure.policy.no_active_analyzer": (
        "Limitación declarada ({region}): no hay un analizador de acceso externo activo; "
        "no se verificaron aquí las políticas de recursos."
    ),
    "exposure.policy.findings_missing": (
        "Limitación declarada ({region}): hay un analizador de acceso externo activo, "
        "pero sus hallazgos no están disponibles en la evidencia guardada."
    ),
    "exposure.policy.findings_incomplete": (
        "Limitación declarada ({region}): algunos hallazgos guardados no se pueden leer."
    ),
    "exposure.policy.finding": (
        "{resource} ({resource_type}, {region}): {status}. Hallazgo {finding} de {analyzer}."
    ),
    "exposure.policy.status.public": "acceso público",
    "exposure.policy.status.external": "acceso externo no público",
    "exposure.policy.status.unknown": "acceso externo (no se sabe si es público)",
    "exposure.policy.principals": "Hallazgo {finding} — entidades principales: {entries}.",
    "exposure.policy.actions": "Hallazgo {finding} — acciones: {entries}.",
    "predefined.managed_database_effective_exposure.title": (
        "Base de datos administrada con exposición efectiva"
    ),
    "predefined.managed_database_effective_exposure.entity": (
        "{resource} ({region}): la ruta de red asociada es alcanzable desde internet "
        "por TCP {port}."
    ),
    "predefined.eks_endpoint_open_to_internet.title": "El punto de acceso de EKS permite 0.0.0.0/0",
    "predefined.eks_endpoint_open_to_internet.entity": (
        "El punto de acceso público de {resource} ({region}) permite 0.0.0.0/0."
    ),
    "predefined.public_snapshot_or_image.title": "Instantánea o AMI pública",
    "predefined.public_s3_bucket.title": (
        "Bucket de S3 público sin bloqueo de acceso público aplicable"
    ),
    "exposure.egress.counts": (
        "Recursos con interfaces de origen: {resources}. "
        "Interfaces con salida alcanzable: {reachable}; "
        "no alcanzable: {unreachable}; desconocida: {unknown}."
    ),
    "exposure.egress.scope": (
        "Los veredictos se refieren al destino internet modelado por el motor de rutas de red, "
        "no a destinos concretos. Los puntos de conexión privados están configurados en la VPC; "
        "aquí no se evalúa si son alcanzables."
    ),
    "exposure.egress.interface": (
        "{resource} — {interface} en {region}, {vpc}/{subnet}: {verdict}; permitido: {allowed}. "
        "Nivel de subred: {tier}; tabla de rutas: {table} ({association}); "
        "salida por grupo de seguridad: {groups}; puntos de conexión de la VPC: {endpoints}."
    ),
    "exposure.egress.gateway": (
        "{interface} → {peer} por {way} {target}; puertos con ruta: {allowed}."
    ),
    "exposure.egress.endpoint": (
        "{vpc}: punto de conexión privado {endpoint} ({endpoint_type}) — {service}."
    ),
    "exposure.dns.counts": (
        "Zonas alojadas listadas: {zones}. Candidatos: {candidate}; "
        "delegaciones para revisar: {delegation_review}; "
        "no verificables: {not_verifiable}; no visibles: {not_visible}; coincidencias: {matched}."
    ),
    "exposure.dns.scope": (
        "Solo alias, CNAME y NS; no se guardan registros A/AAAA ordinarios ni TXT. "
        "Un candidato sigue un patrón de destino de AWS, pero falta en el inventario guardado: "
        "no es un hallazgo ni prueba que el destino perteneciera a la cuenta, se haya eliminado "
        "o que el registro esté huérfano. Otras cuentas no son visibles. "
        "Sin conexión no se pueden verificar los entornos de Beanstalk ni si una IPv4 pública "
        "pertenece a un rango de AWS."
    ),
    "exposure.dns.record": (
        "{name} ({type}), zona {zone_type} {zone} → {targets}; "
        "zona de destino del alias: {alias_zone}. {status} ({target_type})."
    ),
    "exposure.dns.public": "pública",
    "exposure.dns.private": "privada",
    "exposure.dns.status.candidate": "Candidato a revisión",
    "exposure.dns.status.delegation_review": "Delegación para revisar",
    "exposure.dns.status.not_verifiable": "No verificable",
    "exposure.dns.status.not_visible": "No visible en la instantánea de la cuenta",
    "exposure.dns.status.matched": "Coincide con evidencia guardada",
    "exposure.dns.target.hosted_zone": "zona alojada guardada, registro sin verificar",
    "exposure.dns.target.s3_website": "bucket de sitio web de S3",
    "exposure.dns.target.cloudfront": "distribución de CloudFront",
    "exposure.dns.target.load_balancer": "balanceador de carga",
    "exposure.dns.target.beanstalk": "entorno de Elastic Beanstalk",
    "exposure.dns.target.public_ipv4": "dirección IPv4 pública",
    "exposure.dns.target.outside_inventory": "destino fuera del inventario guardado",
    "exposure.dns.target.delegation": "delegación NS",
    "exposure.dns.target.unreadable": "registro ilegible",
    "predefined.expired_certificate.title": "Certificado de ACM caducado",
    "predefined.imported_certificate_expiring.title": (
        "Certificado importado de ACM que caduca en 30 días o menos"
    ),
    "exposure.acm.counts": (
        "Certificados de ACM: {total}; caducados: {expired}; caducan en 30 días o menos: "
        "{expiring}; caducidad desconocida: {unknown}; huérfanos: {orphaned}; "
        "RSA débil: {weak_rsa}."
    ),
    "exposure.acm.scope": (
        "La caducidad se evalúa en el momento de la captura. Huérfano significa que el "
        "certificado no figura ni en InUseBy de ACM ni en la configuración guardada de un "
        "listener, una distribución o un dominio personalizado."
    ),
    "exposure.acm.not_applicable": (
        "Se propone no aplicable para 2.12: los listados de ACM se completaron sin devolver "
        "certificados en ninguna región analizada. El auditor decide."
    ),
    "exposure.acm.certificate": (
        "{domain} ({region}) — {resource}; {type}; estado en ACM: {status}; {use}; {key_info}; "
        "elegibilidad para renovación: {renewal}. Válido desde {not_before} hasta {not_after}: "
        "{expiry} en el momento de la captura ({collected_at})."
    ),
    "exposure.acm.key_size": "{algorithm} ({bits} bits)",
    "exposure.acm.weak_rsa": "RSA por debajo de 2048 bits",
    "exposure.acm.expiry.expired": "caducado",
    "exposure.acm.expiry.expiring": "caduca en 30 días o menos",
    "exposure.acm.expiry.valid": "no caduca en los próximos 30 días",
    "exposure.acm.expiry.unknown": "caducidad desconocida",
    "exposure.acm.type.IMPORTED": "Importado",
    "exposure.acm.type.AMAZON_ISSUED": "Emitido por AWS",
    "exposure.acm.type.PRIVATE": "Emitido por una CA privada",
    "exposure.acm.use.in_use": "En uso",
    "exposure.acm.use.orphaned": "Huérfano",
    "exposure.acm.use.unknown": "Uso desconocido",
    "exposure.acm.wildcards": "{arn} — nombres con comodín: {entries}.",
    "exposure.acm.sans": "{arn} — nombres alternativos del sujeto: {entries}.",
    "exposure.acm.usage": "{arn} — referenciado por {source}: {entries}.",
    "exposure.acm.source.acm/certificates": "InUseBy de ACM",
    "exposure.acm.source.elbv2/load_balancers": "listeners de ELBv2",
    "exposure.acm.source.elb/load_balancers": "listeners de Classic Load Balancer",
    "exposure.acm.source.cloudfront/distributions": "certificados de visor de CloudFront",
    "exposure.acm.source.apigateway/domain_names": "dominios personalizados de API Gateway REST",
    "exposure.acm.source.apigatewayv2/domain_names": "dominios personalizados de API Gateway v2",
    "exposure.acm.finding": "{arn} ({region}) — caduca el {expiry}; capturado el {capture}.",
    "predefined.obsolete_tls_accepted.title": "Acepta TLS anterior a 1.2",
    "predefined.bypassable_cloudfront_origin.title": "Origen de CloudFront eludible",
    "predefined.internet_entry_without_waf.title": "Punto de entrada desde internet sin WAF",
    "exposure.edge.entry_count": "Distribuciones de CloudFront activadas: {count}.",
    "exposure.edge.public_entry": (
        "CloudFront {resource} ({region}): {dns}; alias: {aliases}; {exposure}."
    ),
    "exposure.edge.counts": (
        "Distribuciones de CloudFront: {cloudfront_edge}; ALB de cara a internet: {alb_edge}; "
        "etapas de API: {api_stage_edge}; con WAF asociado: {associated}; "
        "sin asociación de WAF: {absent}; orígenes eludibles de distribuciones activadas: "
        "{bypassable}."
    ),
    "exposure.edge.no_controls": (
        "No se observaron distribuciones de CloudFront ni ACL web de WAF "
        "en el alcance guardado de la cuenta."
    ),
    "exposure.edge.scope": (
        "Los vínculos de CloudFront se basan en nombres de host de origen guardados, no en alias "
        "DNS, mapeos de dominios personalizados de API ni en el enrutamiento a etapas. WAF "
        "muestra asociaciones directas, no el comportamiento de las reglas. La elusión se refiere "
        "a la configuración guardada, no a la alcanzabilidad comprobada."
    ),
    "exposure.edge.distribution": (
        "CloudFront {resource} ({region}, {enabled}): {dns}; alias: {aliases}; "
        "WAF: {waf}; ACL web: {web_acls} (ID: {web_acl_id}); política TLS mínima: {policy}."
    ),
    "exposure.edge.origin": (
        "CloudFront {distribution} → origen {id}: {domain} ({origin_type}; {resource}); "
        "{bypass}. Política de protocolo del origen: {protocol}; OAC: {oac}; OAI: {oai}."
    ),
    "exposure.edge.origin_type.s3": "S3",
    "exposure.edge.origin_type.s3_website": "Sitio web de S3",
    "exposure.edge.origin_type.vpc": "Origen en VPC",
    "exposure.edge.origin_type.custom": "Origen personalizado",
    "exposure.edge.origin_type.alb": "ALB de cara a internet",
    "exposure.edge.origin_type.unknown": "Tipo de origen desconocido",
    "exposure.edge.origin.bypassable": "Eludible",
    "exposure.edge.origin.restricted": "Restringido según la configuración de origen evaluada",
    "exposure.edge.origin.unknown": "Elusión no determinada",
    "exposure.edge.alb_edge": (
        "ALB {resource} ({region}): {dns}; CloudFront: {cloudfront} ({distributions}); "
        "WAF: {waf}; ACL web: {web_acls}."
    ),
    "exposure.edge.api_stage_edge": (
        "API Gateway {api}, etapa {resource} ({region}): CloudFront: {cloudfront} "
        "({distributions}); WAF: {waf}; ACL web: {web_acls}."
    ),
    "exposure.edge.default_disabled": (
        "Punto de entrada de API predeterminado desactivado; "
        "acceso público por dominio personalizado no determinado."
    ),
    "exposure.edge.enabled": "activada",
    "exposure.edge.disabled": "desactivada",
    "exposure.edge.waf.associated": "asociado",
    "exposure.edge.waf.absent": "sin asociación",
    "exposure.edge.waf.unknown": "asociación desconocida",
    "exposure.edge.waf.unsupported": "no admite asociación directa",
    "exposure.edge.cloudfront.managed": "punto de entrada de API Gateway optimizado para el borde",
    "exposure.edge.cloudfront.referenced": "coincide con un nombre de host de origen guardado",
    "exposure.edge.cloudfront.no_match": "no coincide con ningún nombre de host de origen guardado",
    "exposure.edge.cloudfront.unknown": "vínculo de origen desconocido",
    "exposure.edge.tls_counts": (
        "Listeners cifrados: {listener_tls}; políticas TLS de CloudFront: {cloudfront_tls}; "
        "configuraciones de dominio de API Gateway: {api_domain_tls}; TLS obsoleto: {obsolete}; "
        "desconocidos: {unknown}."
    ),
    "exposure.edge.tls_scope": (
        "Abarca los listeners de balanceadores, las distribuciones activadas de CloudFront y "
        "los dominios personalizados de API Gateway. Los conjuntos de cifrado guardados de los "
        "listeners se enumeran sin calificarlos."
    ),
    "exposure.edge.cloudfront_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Política TLS mínima: {policy}; "
        "compatibilidad SSL: {ssl_support}; ARN de certificados: {certificates}."
    ),
    "exposure.edge.default_certificate": (
        "certificado predeterminado de CloudFront (*.cloudfront.net)"
    ),
    "exposure.edge.cloudfront_default_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Política TLS mínima: {policy}; "
        "compatibilidad SSL: {ssl_support}. Usa el {certificate}. "
        "El protocolo mínimo no se puede elevar sin un certificado personalizado."
    ),
    "exposure.edge.finding_default_tls": (
        "{resource} ({region}): usa el {certificate}, cuya política {policy} "
        "acepta TLS anterior a 1.2."
    ),
    "exposure.edge.api_domain_tls": (
        "Dominio {resource} de API Gateway {api} ({region}): {status}. Política de seguridad: "
        "{policy}; tipos de punto de entrada: {endpoints}; ARN de certificados: {certificates}."
    ),
    "exposure.edge.finding_origin": (
        "CloudFront {distribution}, origen {id} ({domain}): {resource} no está limitado a "
        "CloudFront por la configuración de origen evaluada."
    ),
    "exposure.edge.finding_no_waf": "{resource} ({region}), {dns}: sin ACL web de WAF asociada.",
    "exposure.edge.finding_tls": (
        "{resource} ({region}): la política {policy} acepta TLS anterior a 1.2."
    ),
    "predefined.admin_port_effective_exposure.title": (
        "Exposición efectiva en un puerto de administración"
    ),
    "predefined.data_port_effective_exposure.title": "Exposición efectiva en un puerto de datos",
    "segmentation.objective": (
        "Determinar qué recursos pueden comunicarse internamente y si los controles de red "
        "restringen el tráfico o conservan la configuración de fábrica."
    ),
    "segmentation.milestone": (
        "Identificar qué capa filtra el tráfico (ACL de red, grupos de seguridad o rutas), con "
        "qué alcance y qué recursos pueden llegar a los que manejan datos sensibles."
    ),
    "segmentation.limits": (
        "Límites: la alcanzabilidad se calcula con las reglas guardadas; no se mide el tráfico. "
        "Solo se ven las VPC y el emparejamiento de la misma cuenta; no se interpretan las "
        "reglas de cortafuegos ni de dispositivos de red."
    ),
    "segmentation.script.objective": "Objetivo: {value}",
    "segmentation.script.milestone": "Hito: {value}",
    "segmentation.script.question": "Pregunta: {value}",
    "segmentation.script.why": "Por qué importa: {value}",
    "segmentation.script.background": "Contexto: {value}",
    "segmentation.script.3.1.question": (
        "¿Qué VPC y subredes existen, cómo se reparten por niveles y zonas de disponibilidad, y "
        "se usa la VPC predeterminada?"
    ),
    "segmentation.script.3.1.why": (
        "Sin niveles no hay qué segmentar; la VPC predeterminada comienza con subredes públicas."
    ),
    "segmentation.script.3.1.background": (
        "Deduzca el nivel solo de las rutas efectivas. Los nombres y etiquetas solo son "
        "indicios. Si la cobertura verificada no muestra interfaces, confirme o rechace la "
        "propuesta de no aplicabilidad para 3.2–3.7."
    ),
    "segmentation.script.3.2.question": (
        "¿Qué ACL de red son predeterminadas o personalizadas, qué restringen, qué reglas quedan "
        "anuladas y a qué subredes se asocian?"
    ),
    "segmentation.script.3.2.why": (
        "Una ACL que permite todo no filtra el tráfico. Un permiso total anterior deja sin "
        "efecto una denegación posterior."
    ),
    "segmentation.script.3.3.question": (
        "¿Las reglas de entrada interna indican orígenes y puertos concretos o abren todo el "
        "rango de la VPC, todos los puertos o todos los protocolos?"
    ),
    "segmentation.script.3.3.why": (
        "Los grupos de seguridad suelen realizar el filtrado. Las reglas amplias debilitan la "
        "segmentación."
    ),
    "segmentation.script.3.4.question": (
        "¿Se restringe el tráfico saliente interno y externo o se usa el permiso total "
        "predeterminado?"
    ),
    "segmentation.script.3.4.why": (
        "Las reglas de salida determinan con qué puede conectarse un recurso comprometido."
    ),
    "segmentation.script.3.5.question": (
        "¿Qué recursos pueden llegar a los almacenes y cargas con datos sensibles al evaluar "
        "juntos grupos, ACL y rutas?"
    ),
    "segmentation.script.3.5.why": (
        "Esto muestra hasta dónde podría llegar internamente un componente comprometido."
    ),
    "segmentation.script.3.5.background": (
        "Confirme con el auditor qué recursos son sensibles antes de evaluar la alcanzabilidad."
    ),
    "segmentation.script.3.6.question": (
        "¿Se usan grupos predeterminados, hay grupos sin asociar, reglas sin descripción o "
        "grupos que comparten varios niveles de subred?"
    ),
    "segmentation.script.3.6.why": (
        "Son indicios de reglas sin revisar. Un grupo compartido puede unir niveles que deberían "
        "estar separados."
    ),
    "segmentation.script.3.7.question": (
        "¿Qué tabla usa cada subred, hereda la tabla principal, tiene esta salida a internet y "
        "qué rutas tienen destinos inactivos o están en estado blackhole?"
    ),
    "segmentation.script.3.7.why": (
        "Una subred nueva sin asociación explícita hereda la tabla principal y sus rutas."
    ),
    "segmentation.script.3.8.question": (
        "¿Qué redes y cuentas conectan el emparejamiento, las puertas de enlace de tránsito, las "
        "VPN, los enlaces dedicados y PrivateLink, y qué rutas abren?"
    ),
    "segmentation.script.3.8.why": (
        "Estos enlaces amplían la red más allá de la cuenta sin pasar por los controles de cara "
        "a internet."
    ),
    "segmentation.script.3.9.question": (
        "¿Los servicios de AWS en uso tienen puntos de conexión privados y restringen el acceso "
        "sus políticas?"
    ),
    "segmentation.script.3.9.why": (
        "Sin puntos privados, el acceso puede seguir una ruta pública; una política abierta "
        "puede proporcionar una vía de salida."
    ),
    "segmentation.script.3.10.question": (
        "¿Producción y no producción comparten red o están conectadas?"
    ),
    "segmentation.script.3.10.why": (
        "Un entorno de pruebas con menor mantenimiento puede convertirse en una vía hacia "
        "producción."
    ),
    "segmentation.script.3.11.question": "¿Un cortafuegos de red o el filtrado DNS cubre las VPC?",
    "segmentation.script.3.11.why": (
        "Estos controles pueden filtrar destinos y contenido que los grupos de seguridad no "
        "filtran."
    ),
    "segmentation.script.3.12.question": (
        "¿Se revisan las reglas de red con una periodicidad definida?"
    ),
    "segmentation.script.3.12.why": (
        "Es un control de proceso. Las reglas antiguas o sin descripción son indicios, no "
        "pruebas del proceso."
    ),
    "segmentation.summary": "Resumen — {title} ({regions} regiones)",
    "segmentation.counts.3.1": (
        "VPC: {vpc}; subredes: {subnet}; interfaces en VPC predeterminadas: "
        "{default_vpc_with_resources}."
    ),
    "segmentation.counts.3.2": (
        "ACL de red: {acl}; asociaciones a subredes: {acl_association}; denegaciones anuladas: "
        "{nacl_deny_shadowed}."
    ),
    "segmentation.counts.3.3": (
        "Reglas de entrada amplias: {broad_ingress}; orígenes de listas de prefijos sin evaluar: "
        "{prefix_not_evaluated}."
    ),
    "segmentation.counts.3.4": (
        "Salida por grupo — sin restricciones: {egress_unrestricted}; amplia: {egress_broad}; "
        "restringida: {egress_restricted}; desconocida: {egress_unknown}."
    ),
    "segmentation.sensitive.proposals": (
        "Recursos sensibles candidatos: {count}. Confirme o añada recursos antes de calcular."
    ),
    "segmentation.sensitive.calculated": (
        "Destinos confirmados en el alcance: {targets}; grupos de origen: {groups}; "
        "pares de interfaces con resultados desconocidos: {unknown}. "
        "Se excluyen los orígenes de Internet."
    ),
    "segmentation.sensitive.only": "Solo se pueden indicar recursos para el punto 3.5.",
    "segmentation.sensitive.candidate": (
        "{region}, {vpc}: {resource} (ENI {interface}) — {category}; "
        "tipo de interfaz: {interface_type}; solicitante: {requester}."
    ),
    "segmentation.sensitive.target": "Destino: {destination} ({region}, {vpc}).",
    "segmentation.sensitive.group": (
        "{source} ({source_region}; {attribution}) → {destination} ({region}, {vpc}): "
        "{verdict} ({pairs} pares de interfaces)."
    ),
    "segmentation.sensitive.allowed": (
        "{source} → {destination}: se permite {protocol}, puertos: {ports}."
    ),
    "segmentation.sensitive.portless": "no aplica",
    "segmentation.sensitive.block": ("{source_eni} → {destination_eni}: {layer} bloquea — {rule}."),
    "segmentation.sensitive.unknown": ("{source_eni} → {destination_eni}: desconocido — {limits}"),
    "segmentation.sensitive.peer_unknown": (
        "{destination}: cobertura desconocida en la VPC emparejada {peer_vpc} ({peer_region}); "
        "falta evidencia de interfaces o no se puede leer."
    ),
    "segmentation.sensitive.unresolved": (
        "No se pudo identificar {selector} en la evidencia guardada."
    ),
    "segmentation.sensitive.ambiguous": (
        "Identificador ambiguo {selector}; elija un candidato: "
        "{resource} ({service}, {region}, {vpc}; ENI {interface})."
    ),
    "segmentation.sensitive.unavailable": "{selector} ({region}, {vpc}): desconocido — {reason}",
    "segmentation.sensitive.type.rds": "Base de datos RDS",
    "segmentation.sensitive.type.rds_instance": "Instancia RDS en el inventario",
    "segmentation.sensitive.type.rds_cluster": "Clúster RDS en el inventario",
    "segmentation.sensitive.type.elasticache": "Caché ElastiCache",
    "segmentation.sensitive.type.redshift": "Almacén de datos Redshift",
    "segmentation.sensitive.type.opensearch": "Clúster OpenSearch",
    "segmentation.sensitive.type.efs": "Sistema de archivos EFS",
    "segmentation.sensitive.type.fsx": "Sistema de archivos FSx",
    "segmentation.sensitive.type.lambda": "Carga Lambda con interfaz de VPC",
    "segmentation.counts.3.6": (
        "Grupos predeterminados con reglas o en uso: "
        "{default_security_group_in_use_or_with_rules}; grupos sin interfaz: "
        "{unattached_security_group}; reglas sin descripción: "
        "{security_group_rule_without_description}; grupos compartidos entre capas: "
        "{security_group_cross_tier}."
    ),
    "segmentation.counts.3.7": (
        "Subredes: {subnet_table}; tablas principales: {main_table}; rutas principales con "
        "salida a internet: {main_route_table_internet_egress}; destinos inactivos: "
        "{deleted_route_target}; rutas blackhole: {blackhole}."
    ),
    "segmentation.details": "Los detalles empiezan en la página {page}.",
    "segmentation.no_matches": "No hay observaciones coincidentes en la evidencia guardada.",
    "segmentation.no_fact": "Este punto no tiene hechos derivados declarados.",
    "segmentation.process": (
        "Trate este punto mediante una declaración del auditor o una pregunta al cliente, no "
        "mediante un hecho técnico."
    ),
    "segmentation.no_snapshot": "No hay una captura actual; no se ha recopilado evidencia.",
    "segmentation.not_applicable": (
        "Propuesta de no aplicabilidad para 3.2–3.7: no se encontraron interfaces de red en "
        "ninguna región confirmada. El auditor decide; no se ha registrado nada."
    ),
    "segmentation.coverage": "{region}: fuentes ausentes o ilegibles: {unknown}.",
    "segmentation.row.vpc": (
        "{vpc}: CIDR {cidrs}; VPC predeterminada: {default}; interfaces de red: "
        "{interfaces}{hints}."
    ),
    "segmentation.row.subnet": (
        "{vpc} / {az} / {subnet} ({cidr}): {tier}; tabla efectiva: {table}{hints}."
    ),
    "segmentation.row.acl": (
        "{acl} ({vpc}): {default}; asociaciones: {associations}. Restringe frente al permiso "
        "total: IPv4 entrada {in4}, salida {out4}; IPv6 entrada {in6}, salida {out6}."
    ),
    "segmentation.row.acl_association": "La ACL {acl} está asociada con {subnet} ({vpc}).",
    "segmentation.row.subnet_table": "{subnet} ({vpc}): {table} — {association}.",
    "segmentation.row.main_table": (
        "Tabla principal de {vpc}: {table}; salida a internet: {egress}."
    ),
    "segmentation.row.blackhole": "{table} ({vpc}): ruta blackhole {destination} → {target}.",
    "segmentation.row.default_vpc_with_resources": (
        "{vpc}: interfaz {interface}{attachment} en la VPC predeterminada."
    ),
    "segmentation.row.nacl_deny_shadowed": (
        "{acl} ({vpc}), {direction} IPv{version}: la regla de permiso {allow} anula la "
        "denegación {deny}."
    ),
    "segmentation.row.deleted_route_target": (
        "{table} ({vpc}): ruta {destination} → {target}; el destino ya no existe o ya no está "
        "asociado."
    ),
    "segmentation.row.main_route_table_internet_egress": (
        "Tabla principal {table} ({vpc}): ruta de salida a internet {destination} → {target}."
    ),
    "segmentation.row.broad_ingress": (
        "{group} ({vpc}), regla de entrada amplia {rule}: origen {selector}; protocolo {protocol}; "
        "puertos {ports}; abarca un CIDR de la VPC: {covers_vpc}; cualquier IP: {world}; "
        "descripción: {description}."
    ),
    "segmentation.row.prefix_not_evaluated": (
        "{group} ({vpc}), regla {rule}: lista de prefijos {selector} sin evaluar; "
        "no se guardaron entradas resueltas."
    ),
    "segmentation.row.security_group_egress": (
        "{group} / {group_name} ({vpc}): salida — {classification}; "
        "interfaces asociadas: {attachments}."
    ),
    "segmentation.row.security_group_egress_rule": (
        "{group} ({vpc}), regla de salida {rule}: destino {selector}; protocolo {protocol}; "
        "puertos {ports}; abarca un CIDR de la VPC: {covers_vpc}; cualquier IP: {world}; "
        "descripción: {description}."
    ),
    "segmentation.row.security_group_attachments": (
        "{group} ({vpc}): interfaces asociadas: {attachments}."
    ),
    "segmentation.row.security_group_attachment": (
        "{group} ({vpc}): interfaz {interface}; recurso {resource}."
    ),
    "segmentation.row.security_group_tier_attachment": (
        "{group} ({vpc}): subred {subnet} ({tier}); interfaz {interface}; recurso {resource}."
    ),
    "segmentation.row.security_group_ingress_all_vpc": (
        "{group} ({vpc}): la regla de entrada {rule} permite todos los puertos y protocolos desde "
        "al menos un CIDR completo de la VPC ({selector})."
    ),
    "segmentation.row.unrestricted_security_group_egress": (
        "{group} ({vpc}): salida sin restricciones a cualquier IP en al menos una familia "
        "de direcciones."
    ),
    "segmentation.row.default_security_group_in_use_or_with_rules": (
        "{group} ({vpc}): grupo predeterminado con reglas o asociado a una interfaz."
    ),
    "segmentation.row.unattached_security_group": (
        "{group} / {group_name} ({vpc}): sin interfaz asociada."
    ),
    "segmentation.row.security_group_rule_without_description": (
        "{group} ({vpc}): la regla de {direction} {rule} no tiene descripción."
    ),
    "segmentation.row.security_group_cross_tier": (
        "{group} ({vpc}): compartido entre capas de subred: {tiers}."
    ),
    "segmentation.hints": " (indicios de nombre o etiqueta: {hints})",
    "segmentation.page": "Página {page} de {total}",
    "segmentation.page_range": "Página fuera de rango; elija entre 1 y {total}.",
    "segmentation.heading": "Punto {item} | Evidencia y hechos",
    "segmentation.value.unknown": "Desconocido",
    "segmentation.value.none": "Ninguna",
    "segmentation.value.yes": "Sí",
    "segmentation.value.no": "No",
    "segmentation.value.default": "Predeterminada",
    "segmentation.value.custom": "Personalizada",
    "segmentation.value.public": "Pública",
    "segmentation.value.private": "Privada (NAT)",
    "segmentation.value.isolated": "Aislada",
    "segmentation.value.egress_only": "Solo salida IPv6",
    "segmentation.value.main": "Tabla principal heredada",
    "segmentation.value.explicit": "Asociación explícita",
    "segmentation.value.inbound": "entrada",
    "segmentation.value.outbound": "salida",
    "segmentation.value.all_traffic": "Todos los protocolos",
    "segmentation.value.all_ports": "Todos los puertos",
    "segmentation.value.unrestricted": "Sin restricciones",
    "segmentation.value.broad": "Amplia",
    "segmentation.value.restricted": "Restringida",
    "segmentation.value.requester": "Solicitante",
    "segmentation.value.see_vpc_rows": "Consulte el detalle de VPC",
    "segmentation.value.accepter": "Receptor",
    "segmentation.value.local": "Local",
    "segmentation.value.remote": "Remota",
    "segmentation.counts.3.8": (
        "Emparejamientos: {peer}. Puertas de enlace de tránsito: {transit_gateway}; "
        "adjuntos: {transit_attachment}; tablas de rutas: {transit_table}; "
        "rutas observadas: {tgw_route}. VPN: {vpn}. Direct Connect: {dx_connection} conexiones, "
        "{dx_interface} interfaces virtuales, "
        "{dx_gateway} puertas de enlace. Servicios PrivateLink: {private_link}. "
        "Listados secundarios incompletos: {connection_gap}."
    ),
    "segmentation.connections.limits": (
        "Son configuraciones guardadas, no pruebas de tráfico. Se desconoce la alcanzabilidad "
        "más allá de las puertas de enlace de tránsito, las VPN, Direct Connect u otras cuentas. "
        "Un permiso de PrivateLink no demuestra que haya una VPC consumidora conectada."
    ),
    "segmentation.counts.3.9": (
        "VPC con interfaces: {endpoint_vpc}; servicios observados: {endpoint_service_in_use}; "
        "puntos de conexión: {private_endpoint}; "
        "servicios sin punto de conexión: {endpoint_service_missing}; "
        "políticas de acceso completo: {endpoint_full_access_policy}."
    ),
    "segmentation.counts.3.10": (
        "VPC clasificadas o sin clasificar: {vpc_environment}; "
        "conexiones por confirmar: {environment_connection}."
    ),
    "segmentation.counts.3.11": "VPC evaluadas para la cobertura de inspección: {vpc_inspection}.",
    "segmentation.limits.3.9": (
        "El inventario indica la presencia del servicio en la región (en toda la cuenta para S3), "
        "no su uso en una VPC concreta. Un punto de conexión no verifica la conectividad."
    ),
    "segmentation.coverage.3.9": "{region}: evidencia ausente o no concluyente: {unknown}.",
    "segmentation.limits.3.9.service_usage": (
        "La evidencia indica presencia en la región (en toda la cuenta para S3), no uso en una VPC "
        "concreta. Los filtros de métricas guardados pueden confirmar el uso de CloudWatch Logs, "
        "pero su ausencia no descarta que haya grupos de registros. STS siempre está disponible. "
        "Un punto de conexión no verifica la conectividad."
    ),
    "segmentation.limits.3.10": (
        "Las clasificaciones son inferencias a partir de etiquetas y nombres. Las conexiones "
        "son relaciones configuradas, no pruebas de alcanzabilidad."
    ),
    "segmentation.limits.3.11": (
        "La cobertura solo refleja la ubicación de Network Firewall y las asociaciones completadas "
        "de DNS Firewall. No se interpretan las reglas ni se verifica la inspección del tráfico."
    ),
    "segmentation.row.endpoint_vpc": (
        "Observación — {vpc}: servicios presentes en el inventario vinculado: {services}; "
        "puntos de conexión: {endpoints}."
    ),
    "segmentation.row.endpoint_service_in_use": (
        "Observación — {vpc}: servicio en el inventario: {service}."
    ),
    "segmentation.row.endpoint_vpc_observed": (
        "Observación — {vpc}: servicios respaldados por evidencia o siempre disponibles: "
        "{services}; puntos de conexión: {endpoints}."
    ),
    "segmentation.row.endpoint_service_evidenced": (
        "Observación — {vpc}: servicio respaldado por evidencia: {service}."
    ),
    "segmentation.row.endpoint_service_always_available": (
        "Observación — {vpc}: {service}: siempre disponible; no se ha verificado su uso en la VPC."
    ),
    "segmentation.row.endpoint_service_missing": (
        "Observación — {vpc}: no figura un punto de conexión para {service}."
    ),
    "segmentation.row.private_endpoint": (
        "Observación — {vpc}: {endpoint} ({endpoint_type}), {service}; política: {policy}."
    ),
    "segmentation.row.endpoint_full_access_policy": (
        "{endpoint} ({vpc}): política de punto de conexión con acceso completo."
    ),
    "segmentation.row.vpc_environment": (
        "Inferencia — {vpc}: {environment}; etiqueta o nombre coincidente: {hint}."
    ),
    "segmentation.row.vpc_environment_unclassified": (
        "Inferencia — {vpc}: {environment}; etiqueta o nombre examinado: {hint}."
    ),
    "segmentation.row.environment_connection": (
        "Confirme esta conexión: producción {prod_vpc} ({prod_region}) y {environment} {other_vpc} "
        "({other_region}) por {method} {entity}."
    ),
    "segmentation.row.vpc_inspection": (
        "{vpc}: cobertura de Network Firewall: {network_firewall}; "
        "cobertura de DNS Firewall: {dns_firewall}."
    ),
    "segmentation.row.network_firewall": (
        "{vpc}: Network Firewall {firewall}; ARN de la política: {policy_arn}."
    ),
    "segmentation.row.network_firewall_subnet": (
        "{vpc}: Network Firewall {firewall} está ubicado en {subnet}."
    ),
    "segmentation.row.dns_firewall_association": (
        "{vpc}: grupo de reglas de DNS Firewall {group}; estado de la asociación: {state}."
    ),
    "segmentation.row.firewall_without_vpc": (
        "Network Firewall {firewall}: no figura su ubicación en una VPC."
    ),
    "segmentation.value.production": "producción",
    "segmentation.value.development": "desarrollo",
    "segmentation.value.test": "pruebas",
    "segmentation.value.unclassified": "sin clasificar",
    "segmentation.value.peering": "emparejamiento",
    "segmentation.value.shared_transit_gateway": "puerta de enlace de tránsito compartida",
    "segmentation.value.full_access": "acceso completo",
    "segmentation.value.not_full_access": "no se encontró un permiso global sin condiciones",
    "predefined.endpoint_full_access_policy.title": (
        "Política de punto de conexión de VPC con acceso completo"
    ),
    "segmentation.connections.Routes": "rutas de la puerta de enlace de tránsito",
    "segmentation.connections.AllowedPrincipals": "principales autorizados",
    "segmentation.connections.Associations": "asociaciones de puerta de enlace de Direct Connect",
    "segmentation.connections.Attachments": "adjuntos de la puerta de enlace de Direct Connect",
    "segmentation.connections.truncated": "truncado; el servicio indicó que hay más resultados",
    "segmentation.connections.unknown": "no se pudo verificar que esté completo",
    "segmentation.connections.access_denied": "acceso denegado",
    "segmentation.connections.service_disabled": "servicio no disponible",
    "segmentation.connections.error": "falló la lectura",
    "segmentation.row.connection_gap": "{entity}: listado incompleto de {listing} ({state}).",
    "segmentation.row.connection_vpc": "{entity}: VPC local {vpc} ({location}).",
    "segmentation.row.peer": "Emparejamiento de VPC {entity} — {state}; VPC locales: {local}.",
    "segmentation.row.peer_side": (
        "{entity} — {role}: VPC {network}, cuenta {account}, región {location}."
    ),
    "segmentation.row.peer_cidr": "{entity}: red guardada para {network}: {destination}.",
    "segmentation.row.connection_route": (
        "{entity}: tabla {table}, {destination} → {target} ({state}); VPC locales: {local}."
    ),
    "segmentation.row.transit_gateway": (
        "Puerta de enlace de tránsito {entity} — {state}; cuenta {account}; VPC locales: {local}."
    ),
    "segmentation.row.transit_attachment": (
        "Adjunto de tránsito {entity} en {gateway} — {state}; {resource_type} {resource}, "
        "cuenta del recurso {account}, cuenta de la puerta de enlace {owner}; VPC local: {local}; "
        "asociación con la tabla {table} ({association_state})."
    ),
    "segmentation.row.transit_table": (
        "Tabla de tránsito {entity} en {gateway} — {state}; VPC locales asociadas: {local}."
    ),
    "segmentation.row.tgw_route": (
        "Tabla de tránsito {entity}: {destination} → {target} / {resource}, cuenta {account}; "
        "{route_type}, {state}; anuncio de tabla de rutas: {announcement}."
    ),
    "segmentation.row.vpn": (
        "VPN {entity} — {state}; puerta de enlace local {gateway}; VPC locales: {local}; "
        "puerta de enlace del cliente {customer}, dirección {address}."
    ),
    "segmentation.row.vpn_network": "VPN {entity}: selector de red {side}: {destination}.",
    "segmentation.row.vpn_static_route": "VPN {entity}: ruta estática {destination} ({state}).",
    "segmentation.row.dx_connection": (
        "Direct Connect {entity} — {state}; cuenta {account}; VPC locales: {local}."
    ),
    "segmentation.row.dx_interface": (
        "Interfaz virtual de Direct Connect {entity} — {state}; tipo {interface_type}; "
        "conexión {connection}; puerta de enlace {gateway}; cuenta de la interfaz {account}; "
        "VPC locales: {local}; dirección del cliente {address}, ASN {asn}."
    ),
    "segmentation.row.dx_gateway": (
        "Puerta de enlace de Direct Connect {entity} — {state}; "
        "cuenta {account}; VPC locales: {local}."
    ),
    "segmentation.row.dx_attachment": (
        "Puerta de enlace de Direct Connect {entity}: adjunto a {interface} "
        "({interface_type}, {location}, cuenta {account}) — {state}."
    ),
    "segmentation.row.dx_association": (
        "Puerta de enlace de Direct Connect {entity}: asociación {association_id} con "
        "{resource_type} {network} ({location}, cuenta {account}) — {state}; VPC locales: {local}."
    ),
    "segmentation.row.dx_filter_prefix": (
        "Interfaz de Direct Connect {entity}: prefijo del filtro de rutas {destination}."
    ),
    "segmentation.row.dx_allowed_prefix": (
        "Asociación de Direct Connect {entity}: prefijo permitido {destination}."
    ),
    "segmentation.row.private_link": (
        "Servicio PrivateLink {entity} — {state}; VPC locales: {local}; "
        "requiere aceptación: {acceptance}."
    ),
    "segmentation.row.private_link_balancer": (
        "PrivateLink {entity}: balanceador {balancer}, cuenta {account}; VPC local: {local}."
    ),
    "segmentation.row.private_link_principal": (
        "PrivateLink {entity}: Principal autorizado {principal} ({principal_type}), "
        "cuenta {account}."
    ),
    "segmentation.row.private_link_no_principals": (
        "PrivateLink {entity}: no hay principales autorizados."
    ),
    "predefined.security_group_ingress_all_vpc.title": (
        "Entrada del grupo de seguridad abierta a un CIDR completo de la VPC"
    ),
    "predefined.unrestricted_security_group_egress.title": (
        "Salida sin restricciones en un grupo de seguridad"
    ),
    "predefined.default_security_group_in_use_or_with_rules.title": (
        "Grupo de seguridad predeterminado con reglas o en uso"
    ),
    "predefined.default_vpc_with_resources.title": "Recursos en la VPC predeterminada",
    "predefined.nacl_deny_shadowed.title": "Denegación de ACL anulada por un permiso total",
    "predefined.deleted_route_target.title": "Ruta a un destino que ya no existe",
    "predefined.main_route_table_internet_egress.title": (
        "Tabla de rutas principal con salida a internet"
    ),
    "reference": "Referencia",
    "network_path.verdict": "Veredicto de alcanzabilidad",
    "network_path.reachable": "alcanzable",
    "network_path.unreachable": "no alcanzable",
    "network_path.unknown": "desconocido",
    "network_path.basis": "Calculado a partir de las reglas guardadas, sin probar con tráfico.",
    "network_path.interfaces_only": (
        "Solo se evalúan las reglas de red guardadas, no las aplicaciones ni las políticas."
    ),
    "network_path.ambiguous": "Ambigüedad en un extremo. Elige uno de los candidatos.",
    "network_path.no_vpc": (
        "Este recurso no tiene red VPC; el acceso se rige por políticas. "
        "No se aplica un veredicto de alcanzabilidad."
    ),
    "network_path.unresolved": "No se pudo identificar un extremo con la evidencia guardada.",
    "network_path.source": "Origen",
    "network_path.destination": "Destino",
    "network_path.attachment": "atribuida por la vinculación",
    "network_path.requester": "atribuida por el solicitante",
    "network_path.inferred": "atribución inferida",
    "network_path.unattributed": "sin atribuir",
    "network_path.allowed": "Protocolos y puertos de destino permitidos según las reglas guardadas",
    "network_path.ephemeral": (
        "TCP/UDP requiere un puerto de retorno común entre 1024 y 65535; "
        "el cliente podría usar otro puerto."
    ),
    "network_path.limit": "Límite de visibilidad",
    "network_path.internet": "Internet pública",
    "network_path.internet_only": "Al menos un extremo debe tener una interfaz de red guardada.",
    "network_path.internet_acl_range": "La ACL trata de forma distinta parte de Internet.",
    "network_path.cross_account_peering": "No hay visibilidad de la otra cuenta emparejada.",
    "network_path.peering": "emparejamiento de VPC de la misma cuenta",
    "network_path.transit_gateway": "No hay visibilidad tras la puerta de enlace de tránsito.",
    "network_path.vpn_or_direct_connect": (
        "No hay visibilidad tras la puerta de enlace privada virtual (VPN o Direct Connect)."
    ),
    "network_path.vpc_endpoint": "No se evalúa el enrutamiento tras el punto de enlace de VPC.",
    "network_path.appliance_route": "No se ve el reenvío en la interfaz o instancia de destino.",
    "network_path.unsupported_route_target": "La topología guardada no cubre el destino de ruta.",
    "network_path.wrong_route_target": "El destino de la ruta no permite llegar a este extremo.",
    "network_path.filtered": "ruta filtrada",
    "network_path.internet_gateway": "puerta de enlace de Internet",
    "network_path.egress_only_gateway": "puerta de enlace de Internet solo de salida",
    "network_path.egress_only_ingress": "la puerta de enlace solo de salida bloquea la entrada",
    "network_path.no_public_address": "sin dirección pública",
    "network_path.nat_gateway": "puerta de enlace NAT pública",
    "network_path.nat_gateway_accepts_no_inbound": (
        "Las puertas de enlace NAT no aceptan conexiones entrantes"
    ),
    "network_path.private_nat": "la puerta de enlace NAT privada no permite llegar a Internet",
    "network_path.nat_private_acl": "ACL de la subred NAT (lado privado)",
    "network_path.nat_public_acl": "ACL de la subred NAT (lado de Internet)",
    "network_path.missing_evidence": "Falta evidencia necesaria, es ambigua o no se puede leer",
    "network_path.missing_endpoint": "No se identifica un extremo en la evidencia guardada.",
    "network_path.missing_interface": "No hay una interfaz utilizable en la evidencia guardada.",
    "network_path.missing_address": (
        "No hay una dirección IPv4 privada ni IPv6 utilizable en la evidencia guardada."
    ),
    "network_path.same_interface": "No se evalúan rutas dentro de la misma interfaz.",
    "network_path.prefix_list": "Falta evidencia de la lista de prefijos o no se puede leer.",
    "network_path.prefix_list_id": "ID de lista de prefijos",
    "network_path.customer_prefix_list": "Lista de prefijos del cliente",
    "network_path.aws_service": "Servicio de AWS",
    "network_path.matching_entry": "Entrada coincidente",
    "network_path.aws_service_range": "No hay rutas IP para el rango del servicio de AWS.",
    "network_path.icmp_type_code": "No se evalúa el retorno de tipos y códigos ICMP específicos.",
    "network_path.no_common_address_family": "No hay familia de direcciones común a los extremos.",
    "network_path.source_sg": "Grupos de seguridad de origen",
    "network_path.source_acl": "ACL de red de origen",
    "network_path.route": "Tabla de rutas",
    "network_path.destination_acl": "ACL de red de destino",
    "network_path.destination_sg": "Grupos de seguridad de destino",
    "network_path.destination_interface": "Interfaz de destino",
    "network_path.allow": "permite",
    "network_path.block": "bloquea",
    "network_path.partial": "parcial",
    "network_path.forward": "ida",
    "network_path.return": "retorno",
    "network_path.implicit_deny": "denegación implícita",
    "network_path.security_groups_not_applicable": (
        "Los grupos de seguridad no se aplican a esta interfaz"
    ),
    "network_path.same_subnet": "misma subred: no atraviesa la tabla de rutas ni la ACL de red",
    "network_path.no_matching_route": "ninguna ruta coincide",
    "network_path.blackhole": "ruta descartada (blackhole)",
    "network_path.deleted_route_target": "destino de ruta eliminado o inexistente",
    "network_path.no_common_return_port": "no hay un puerto de retorno común a ambas ACL de red",
    "network_path.local": "ruta local",
    "network_path.evidence": "Evidencia",
    "network_path.no_snapshot": "No hay una captura vigente; no se ha recopilado evidencia.",
    "network_path.invalid_filter": (
        "Elige el nombre o número del protocolo; los puertos de destino TCP/UDP van de 0 a 65535."
    ),
    "network_path.page_start": "Página fuera de rango; la numeración empieza en 1.",
    "network_path.withheld": "El filtro de privacidad impidió mostrar la ruta de red.",
    "network_path.unavailable": "No se puede consultar la evidencia guardada de la ruta de red.",
    "confirmation.expired": (
        "La confirmación caducó sin respuesta. No se cambió nada. Vuelve a solicitar la acción."
    ),
    "logbook.full_hint": " [completa: seq={seq}]",
    "logbook.answering_models": "Modelos: {models}",
    "logbook.unknown_entry": "No hay ninguna entrada del registro con ese número.",
    "permissions.broad_action_compaction": (
        "Las acciones explícitas se cuentan, no se enumeran. "
        "Las declaraciones completas están en la evidencia guardada de la política."
    ),
    "permissions.aws_managed_summary": (
        "Las políticas administradas por AWS se resumen. "
        "Filtra por política para ver sus declaraciones completas."
    ),
    "permissions.unassigned": "No está asignada a usuarios ni roles en la evidencia verificada.",
    "permissions.statement_index": (
        "Las señales de cada asignación remiten a números de declaración en matching_statements. "
        "matched_actions muestra los patrones declarados que coinciden con el vocabulario de "
        "{item_id}; "
        "omitted_actions cuenta las demás acciones declaradas. "
        "Las declaraciones completas están en la evidencia guardada de la política."
    ),
    "finding.accept": "¿Aceptar el hallazgo propuesto {finding_id} (criticidad: {severity})?",
    "finding.declaration": "Declaración del auditor",
    "finding.edit": "¿Editar el hallazgo aceptado {finding_id}? Antes → Después",
    "finding.field.severity": "Criticidad",
    "finding.field.title": "Título",
    "finding.field.description": "Descripción",
    "predefined.weak_password_policy.title": "Política de contraseñas no robusta",
    "predefined.weak_password_policy.revalidation": (
        "{key} en {region}: han cambiado los requisitos afectados"
    ),
    "predefined.weak_password_policy.affected": (
        "Afectada: política de contraseñas IAM de la cuenta."
    ),
    "predefined.weak_password_policy.default_baseline": (
        "Línea base predeterminada de Drystone (sin marco): al menos {length} caracteres; "
        "impedir la reutilización de las últimas {count} contraseñas; exigir mayúsculas, "
        "minúsculas, números y símbolos. Sin umbral de caducidad."
    ),
    "predefined.weak_password_policy.pci_baseline": (
        "{framework}: al menos {length} caracteres con letras y números (8.3.6); impedir la "
        "reutilización de las últimas {count} contraseñas (8.3.7); caducidad en un máximo de "
        "{days} días cuando la contraseña es el único factor (8.3.9)."
    ),
    "predefined.weak_password_policy.letters": "No se exigen letras.",
    "predefined.weak_password_policy.expiry": (
        "La caducidad está desactivada o supera los {days} días; la evidencia guardada de IAM "
        "muestra una contraseña de consola habilitada sin MFA activa."
    ),
    "predefined.weak_password_policy.not_configured": (
        "No se ha configurado una política de contraseñas personalizada."
    ),
    "predefined.weak_password_policy.length": (
        "La longitud mínima de la contraseña es inferior a {length}."
    ),
    "predefined.weak_password_policy.reuse": (
        "No se impide reutilizar las últimas {count} contraseñas."
    ),
    "predefined.weak_password_policy.uppercase": "No se exigen mayúsculas.",
    "predefined.weak_password_policy.lowercase": "No se exigen minúsculas.",
    "predefined.weak_password_policy.numbers": "No se exigen números.",
    "predefined.weak_password_policy.symbols": "No se exigen símbolos.",
    "predefined.mfa_not_enforced.title": "MFA no obligatorio",
    "predefined.users_that_do_not_sign_in.title": "Usuarios que no acceden",
    "predefined.access_keys_not_rotated.title": "Claves que no rotan",
    "predefined.policies_attached_directly_to_users.title": (
        "Políticas asignadas directamente al usuario"
    ),
    "predefined.iam.affected": "Afectados:",
    "predefined.iam.user": "{user}",
    "predefined.iam.inactive_console": "{user} — consola: {age}",
    "predefined.iam.inactive_key": "{user} — clave de acceso en posición {slot}: {age}",
    "predefined.iam.report_key": (
        "{user} — clave de acceso en posición {slot}, emitida el {date}: {age}"
    ),
    "predefined.iam.listed_key": (
        "{user} — clave de acceso listada {slot}, emitida el {date}: {age}"
    ),
    "predefined.iam.days": "{days} días",
    "predefined.iam.no_use": "sin uso registrado",
    "predefined.iam.inactivity_caveat": (
        "La falta de uso registrado no demuestra que la credencial nunca se utilizara."
    ),
    "predefined.iam.matches_found": (
        "Se ha encontrado una denegación condicionada a MFA en las políticas guardadas "
        "de usuarios o grupos."
    ),
    "predefined.iam.none_detected": (
        "No se ha encontrado una denegación condicionada a MFA en las políticas revisadas "
        "de usuarios o grupos."
    ),
    "predefined.iam.unknown": "La cobertura de las políticas de MFA es incompleta.",
    "predefined.iam.mfa_caveat": (
        "La evidencia de las políticas no demuestra que se exija MFA de forma efectiva "
        "a ningún usuario."
    ),
    "predefined.iam.report_caveat": (
        "El informe de credenciales puede ser hasta cuatro horas anterior a la foto."
    ),
    "predefined.iam.revalidation": "Han cambiado las identidades o credenciales de IAM afectadas.",
    "severity.critical": "crítica",
    "severity.high": "alta",
    "severity.medium": "media",
    "severity.low": "baja",
    "severity.info": "informativa",
    "phase.discovery.unknown": "Identificador de fase desconocido o no disponible.",
    "phase.discovery.ambiguous": "Identificador de fase ambiguo.",
    "phase.discovery.valid": "Identificadores de fase válidos:",
    "phase.catalog": "Fases del catálogo:",
    "phase.state.not_started": "sin iniciar",
    "phase.state.in_progress": "en curso",
    "phase.state.closed": "cerrada",
    "closure.question": "¿Cerrar Fase {number} · {title}?",
    "closure.pending": (
        "Pendientes: {required} obligatorios, {optional} opcionales, {proposals} sin decidir."
    ),
    "closure.proposal": "{count} propuesta",
    "closure.proposals": "{count} propuestas",
    "closure.gap.proposals": "Propuestas de hallazgo sin decidir",
    "closure.gap.required": "Obligatorios sin tratar (limitaciones declaradas)",
    "closure.gap.optional": "Opcionales sin tratar",
    "closure.reference": "Referencia de progreso",
    "closure.decision": "Decisión",
    "live.question": "¿Autorizar este comando de AWS{warning}? [ref {reference}]: {command}",
    "live.warning": " (lee contenido del cliente)",
    "regions.question": "Confirma el alcance regional del inventario o edita la lista.",
    "regions.proposed": "Regiones propuestas",
    "regions.reason.resources": "recursos: {count}",
    "regions.reason.previous": "confirmada previamente",
    "regions.type.inventory/ec2_instances": "instancias de EC2",
    "regions.type.inventory/ec2_vpcs": "VPC",
    "regions.type.inventory/ec2_subnets": "subredes",
    "regions.type.inventory/ec2_security_groups": "grupos de seguridad",
    "regions.type.inventory/ec2_network_acls": "ACL de red",
    "regions.type.inventory/ec2_route_tables": "tablas de rutas",
    "regions.type.inventory/ec2_internet_gateways": "puertas de enlace de Internet",
    "regions.type.inventory/ec2_nat_gateways": "puertas de enlace NAT",
    "regions.type.inventory/ec2_volumes": "volúmenes de EBS",
    "regions.type.inventory/ec2_addresses": "direcciones IP elásticas",
    "regions.type.inventory/elasticloadbalancingv2_load_balancers": (
        "balanceadores de carga de aplicación o red"
    ),
    "regions.type.inventory/elasticloadbalancing_load_balancers": (
        "balanceadores de carga clásicos"
    ),
    "regions.type.inventory/rds_instances": "instancias de RDS",
    "regions.type.inventory/rds_clusters": "clústeres de RDS",
    "regions.type.inventory/lambda_functions": "funciones de Lambda",
    "regions.type.inventory/ecs_clusters": "clústeres de ECS",
    "regions.type.inventory/eks_clusters": "clústeres de EKS",
    "regions.type.inventory/dynamodb_tables": "tablas de DynamoDB",
    "regions.type.inventory/sqs_queues": "colas de SQS",
    "regions.type.inventory/sns_topics": "temas de SNS",
    "regions.type.inventory/ecr_repositories": "repositorios de ECR",
    "regions.type.inventory/secretsmanager_secrets": "secretos de Secrets Manager",
    "regions.type.inventory/cloudformation_stacks": "pilas de CloudFormation",
    "regions.type.inventory/apigateway_rest_apis": "API REST de API Gateway",
    "regions.type.inventory/apigatewayv2_apis": "API HTTP de API Gateway",
    "regions.type.inventory/efs_file_systems": "sistemas de archivos de EFS",
    "capture.idle": "No hay ninguna captura en curso.",
    "capture.job_missing": "No se encontró un trabajo de captura con ese ID.",
    "capture.snapshots_unavailable": "No hay fotos de inventario o completas que se puedan leer.",
    "capture.inventory": "Última foto de inventario",
    "capture.full": "Última foto completa",
    "capture.snapshot": "{label}: {name} | Fecha: {date} | Regiones: {regions} | Huecos: {gaps}",
    "capture.gaps_unknown": "desconocidos",
    "regions.selection": "Selección",
    "regions.none": "ninguna",
    "regions.form": "Confirmar regiones del inventario",
    "regions.field": "Regiones",
    "regions.description": "Regiones de AWS separadas por comas",
    "creation.question": (
        "¿Crear el proyecto para la cuenta de AWS {account} con el perfil {profile}?"
    ),
    "creation.name": "Nombre",
    "creation.slug": "Identificador",
    "creation.partition": "Partición",
    "creation.framework": "Marco de auditoría",
    "logbook.phase_reopened": "A petición del auditor",
    "phase.active": "Fase activa: {phase}",
    "phase.resumed": (
        "Fase reanudada. Fase activa: {phase}. Progreso obligatorio: {resolved}/{total}."
    ),
    "logbook.audit_identity": (
        "Identidad de auditoría: {arn}. La cuenta de AWS {account} se verificó mediante STS "
        "antes de recopilar la evidencia de la instantánea."
    ),
    "scribe.label.note": "nota",
    "scribe.label.fact": "hecho comprobado",
    "scribe.label.inference": "inferencia",
    "scribe.label.auditor_declaration": "declaración del auditor",
    "scribe.label.evidence_limitation": "limitación de la evidencia",
    "scribe.label.item_addressed": "punto tratado",
    "scribe.label.proposed_finding": "hallazgo propuesto",
    "scribe.label.finding_discard": "hallazgo descartado",
    "scribe.label.finding_undo_discard": "descarte deshecho",
    "scribe.label.finding_revalidate": "hallazgo revalidado",
    "scribe.label.item_reopened": "punto reabierto",
    "scribe.label.amendment": "corrección",
    "scribe.label.discrepancy": "discrepancia",
    "scribe.discrepancy.candidate_note": "Nota candidata (no atribuida al auditor): {text}",
    "scribe.label.client_question": "pregunta al cliente",
    "scribe.label.client_answer": "respuesta del cliente (declaración del auditor)",
    "scribe.label.scope_decision": "decisión de alcance",
    "scribe.refusal.annotation": "no se pudo anotar",
    "scribe.refusal.kind": "no se pudo anotar: {label}",
    "scribe.refusal.item": "no se pudo marcar {item_id} como tratado",
    "scribe.refusals.unresolved": "Anotaciones pendientes por rechazo:",
    "scribe.phase_not_in_progress": "la fase {phase_id} no está en curso",
    "scribe.unknown_reason": "el motor rechazó la anotación ({detail})",
    # Writer errors supply the English message, which also serves as the base text.
    "scribe.reason.unsafe annotation data": "los datos de la anotación no son seguros",
    "scribe.reason.invalid annotation data": "los datos de la anotación no son válidos",
    "scribe.reason.empty annotation text": "el texto de la anotación está vacío",
    "scribe.reason.client answer must link to an open question": (
        "la respuesta requiere una pregunta abierta"
    ),
    "scribe.reason.scope decision must be explicit": "la decisión de alcance debe ser explícita",
    "scribe.reason.reviewed item requires collected evidence": (
        "el punto requiere evidencias recopiladas"
    ),
    "scribe.reason.reviewed item requires conclusion and collected evidence": (
        "el punto requiere una conclusión y evidencias recopiladas"
    ),
    "scribe.reason.auditor declaration requires a statement": "falta la declaración del auditor",
    "scribe.reason.item treatment requires a reason": "falta el motivo del tratamiento",
    "scribe.reason.external reference requires an HTTP or HTTPS URL": (
        "la referencia requiere una URL HTTP o HTTPS"
    ),
    "scribe.reason.URL requires an external reference note": (
        "la URL solo se admite en una referencia externa"
    ),
    "scribe.reason.proposed finding requires a valid citation": (
        "el hallazgo propuesto requiere una cita válida"
    ),
    "scribe.reason.invalid citation": "la cita no es válida",
    "scribe.reason.citation does not exist or is invalid": "la cita no existe o no es válida",
    "scribe.reason.unsafe citation": "la cita no es segura",
    "scribe.reason.failed live reads only support a limitation": (
        "las lecturas en vivo fallidas solo respaldan una limitación"
    ),
    "scribe.reason.unknown catalog item": "el punto no figura en el catálogo",
    "scribe.reason.item scope requires a phase": "el punto debe pertenecer a una fase",
    "scribe.reason.clarify which note or review to correct": (
        "aclara qué nota o revisión quieres corregir"
    ),
    "scribe.reason.discrepancy requires collected evidence": (
        "la discrepancia requiere evidencias recopiladas"
    ),
    "scribe.reason.discrepancy target must exist and be active": (
        "la entrada contradicha debe existir y estar activa"
    ),
    "scribe.reason.reopening must target an item review": "solo se puede reabrir un punto revisado",
    "scribe.reason.invalid correction fields for target entry": (
        "la corrección no es válida para esa entrada"
    ),
    "scribe.reason.invalid text correction": "el texto de la corrección no es válido",
    "scribe.reason.verified correction lacks collected evidence": (
        "faltan evidencias recopiladas para corregir"
    ),
    "scribe.reason.not applicable or blocked item requires a reason": "el punto requiere un motivo",
    "scribe.reason.revalidation requires collected evidence": (
        "faltan evidencias recopiladas para revalidar"
    ),
    "scribe.reason.revalidation requires a current snapshot citation": (
        "la cita no es de la foto vigente"
    ),
    "scribe.reason.revalidation by declaration requires a statement without citations": (
        "falta la declaración del auditor sin citas"
    ),
    "scribe.reason.finding is not awaiting revalidation": "el hallazgo no está por revalidar",
    "scribe.reason.annotation refused": "el motor rechazó la anotación",
}

_TRANSLATIONS = {"es": _ES}


def engine_text(key: str, language: str = "en", /, **values: object) -> str:
    """Render a text template without translating any substituted values."""
    return _TRANSLATIONS.get(language, {}).get(key, _EN[key]).format(**values)


def inventory_resource_type(key: str, language: str) -> str:
    if key in INVENTORY_LABELS:
        return engine_text(f"regions.type.{key}", language)
    return key.removeprefix("inventory/").replace("_", " ")


def scribe_label(kind: str | None, language: str) -> str | None:
    """Do not echo an unrecognised annotation kind in a rejection heading."""
    key = f"scribe.label.{kind}"
    return engine_text(key, language) if key in _EN else None


def scribe_reason(reason: str, language: str, *, phase_id: str | None = None) -> str:
    phase_key = "scribe.phase_not_in_progress"
    if phase_id is not None and reason == engine_text(phase_key, phase_id=phase_id):
        return engine_text(phase_key, language, phase_id=phase_id)
    if translated := _TRANSLATIONS.get(language, {}).get(f"scribe.reason.{reason}"):
        return translated
    return engine_text("scribe.unknown_reason", language, detail=reason)
