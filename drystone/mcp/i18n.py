"""Engine-authored text, with English as the fallback for every key."""

from drystone.facts.labels import INVENTORY_LABELS

_EN = {
    "read.long": (
        "Long read: {pages} pages. Narrow the read with its filters, or ask for only the page "
        "that answers the question."
    ),
    "facts.names.identity_filter": (
        "Names need detail mode: filtering by identity name is a detail request. Pass detail=true "
        "only when the auditor asks for names."
    ),
    "facts.names.identity_unsupported": (
        "Identity filters are not supported for phase 4 facts; read the detail output instead."
    ),
    "facts.names.requested": "Names included: detail mode was requested for this phase fact.",
    "facts.names.withheld": (
        "Names withheld: this answer gives classes, counts and regions only. Use detail=true "
        "only when the auditor asks for names."
    ),
    "region_scope.script.question": "{fallback}",
    "region_scope.script.why": "{fallback}",
    "region_scope.script.background": "{fallback}",
    "region_scope.confirm": (
        "No auditor region scope decision is recorded. Ask the auditor to confirm which "
        "regions are in scope. Do not propose a limitation for missing out-of-scope evidence."
    ),
    "region_scope.conclusion": "The auditor confirmed these regions in scope: {regions}.",
    "region_scope.reason": "Auditor's region scope decision {decision}",
    "region_scope.propose": (
        "Propose 1.3 as reviewed with review_item_propose, basis auditor_declaration, "
        "reason: {reason}. Do not cite inventory as the basis. Ask the auditor only to accept "
        "the proposal, not to confirm the regions again."
    ),
    "review.reason.region scope must use the auditor declaration basis": (
        "region scope must use the auditor declaration basis"
    ),
    "region_scope.outside": "{region}: {count} observed non-default resources outside scope.",
    "region_scope.question": (
        "Possible finding in 1.3: is the activity outside the confirmed regions expected? "
        "Raise it separately; it does not block the region confirmation."
    ),
    "review.reason.auditor declaration proposal requires a scope decision reason": (
        "name the auditor's recorded region scope decision by its logbook ID in the reason"
    ),
    "review.reason.an auditor declaration proposal cannot claim evidence": (
        "an auditor declaration proposal cannot claim evidence"
    ),
    "review.closed": "Reopen the phase before reviewing it.",
    "review.procedure": (
        "Automatic phase review for {phase}. Pending items: {items}\n"
        "Use only captured evidence; never call AWS. Skip items addressed by the auditor. "
        "Save each treatment immediately with review_item_propose and cite collected snapshot "
        "evidence for evidence-based conclusions. For what AWS cannot show, leave an open "
        "question as a limitation, not an invented answer. Exception: for 1.3, read phase_facts "
        "for the auditor's region scope and do not propose a coverage limitation. "
        "Every treatment is an assistant "
        "proposal until the auditor confirms it. Never give a compliance verdict. Write in "
        "the project language; cite framework controls by prefixed id only, and do not "
        "treat a framework reference as client evidence. Do not claim a framework reference "
        "exists unless one was loaded."
    ),
    "review.error": "Automatic phase review could not proceed: {reason}",
    "review.confirmation.required": "requires auditor confirmation",
    "review.item.stale": "Proposal changed; request the decision again",
    "review.relation.stale": "Relation changed; request the decision again",
    "review.relation.outside_focus": (
        "Relation {requirement} was refused, not the whole review: its citations are outside "
        "the review focus. Evidence outside the focus: {outside}. Review focus of this control: "
        "{focus}. Relate other items, or leave this control unreviewed with review_annex_record."
    ),
    "review.reason.outside the review focus": "outside the review focus",
    "review.reason.a proposed finding lacks cited collected evidence": (
        "a proposed finding lacks cited collected evidence; accept it with finding_accept"
    ),
    "review.reason.no review run is open for this phase": "no review run is open for this phase",
    "review.focus.annex": "Items outside the review focus: {ids}",
    "review.focus": (
        "Review focus (evidence types: {evidence}; resources: {resources}). Item and finding "
        "proposals use this focus; a control with its own review focus limits only its "
        "relations to that focus."
    ),
    "framework.reason.evidence_type": "unknown Drystone evidence type",
    "framework.reason.renamed": (
        'pre-rename field; load the reference again with "controls" instead of "requirements"'
    ),
    "framework.resource_warning": (
        "Warning: resource ids not found in the current full snapshot: {ids}."
    ),
    "review.confirmation.declined": "Declined by the auditor: nothing was executed or applied.",
    "review.confirmation.cancelled": "Cancelled by the auditor: nothing was executed or applied.",
    "review.confirmation.unauthorized": (
        "Not authorized: the answer lacked the explicit accept decision, or the reference "
        "no longer matches the displayed action; nothing was executed or applied."
    ),
    "review.reason.invalid": "invalid review request",
    "review.reason.full snapshot required": "phase requires a readable full snapshot",
    "review.reason.phase is not in progress": "phase is not in progress",
    "review.reason.unknown phase item": "unknown phase item",
    "review.reason.item already addressed by the auditor": "item already addressed by the auditor",
    "review.reason.item already addressed": "item already addressed",
    "review.reason.item already proposed or rejected": "item already proposed or rejected",
    "review.reason.item already proposed, rejected or questioned": (
        "item already proposed, rejected or questioned"
    ),
    "review.reason.item requires collected snapshot evidence": (
        "item requires collected snapshot evidence"
    ),
    "review.reason.a limitation or not applicable proposal cannot claim evidence": (
        "a limitation or not applicable proposal cannot claim evidence"
    ),
    "review.reason.proposal changed": "proposal changed",
    "review.reason.finding proposal changed": "finding proposal changed",
    "review.reason.relation changed": "relation changed",
    "review.reason.review changed": "review changed",
    "review.reason.finding requires collected snapshot evidence": (
        "finding requires collected snapshot evidence"
    ),
    "review.reason.question and reason are required": "question and reason are required",
    "review.reason.no matching framework reference for this review run": (
        "no matching framework reference for this review run"
    ),
    "review.reason.pending proposal of an ended review run: the framework reference changed; "
    "reject it now or accept it in a new review run": (
        "pending proposal of an ended review run: the framework reference changed; reject it "
        "now or accept it in a new review run"
    ),
    "review.reason.framework reference changed during review": (
        "framework reference changed during review"
    ),
    "review.reason.run annex already recorded": "run annex already recorded",
    "review.reason.annex already recorded for this run": "annex already recorded for this run",
    "review.reason.annex must list each unreviewed framework control id exactly once": (
        "annex must list each unreviewed framework control id exactly once"
    ),
    "review.reason.unknown framework control id in loaded reference": (
        "unknown framework control id in loaded reference"
    ),
    "review.reason.explanation is required": "explanation is required",
    "review.reason.framework control already proposed in this run": (
        "framework control already proposed in this run"
    ),
    "review.reason.relation needs valid phase item or finding ids": (
        "relation needs valid phase item or finding ids"
    ),
    "review.reason.finding must be proposed or accepted in this phase": (
        "finding must be proposed or accepted in this phase"
    ),
    "review.reason.contradicted relation requires a proposed or accepted finding": (
        "contradicted relation requires a proposed or accepted finding"
    ),
    "review.reason.supported relation requires cited collected AWS evidence": (
        "supported relation requires cited collected AWS evidence"
    ),
    "review.saved": "Assistant proposal saved for {item}: {proposal}",
    "review.missing": "Proposal is no longer pending; request the review again.",
    "review.accept": "accept",
    "review.reject": "reject",
    "review.confirm": (
        "Confirm {action} for assistant proposal {item}? Basis: {basis}. {detail}\n"
        "Reference: {reference}"
    ),
    "review.accepted": "Auditor confirmed treatment of {item}.",
    "review.rejected": "Auditor rejected proposal for {item}; item remains pending.",
    "review.run.instructions": (
        "Record AWS evidence gaps with review_item_question, not an item treatment. "
        "Record cited observations with review_finding_propose; they remain proposed findings. "
        "Finish with review_run_summary; offer auditor-confirmed review_run_accept_all or "
        "review_run_reject_all, or individual decisions. Never decide for the auditor. "
        "No framework reference may be loaded or replaced while this run is open: the run "
        "closes when every proposal is decided or the auditor ends it with review_run_end. "
        "After an ended focused run, if the reference changed, its pending proposals can be "
        "rejected now or accepted in a new review run."
    ),
    "review.run.question_saved": "Open question saved for {item}: {question}",
    "review.run.finding_saved": "Proposed finding saved: {finding}",
    "review.run.summary": (
        "Automatic phase review for {phase}\nPending: {pending}\nAccepted: {accepted}\n"
        "Rejected: {rejected}\nAuditor-addressed items: {auditor}\nOpen questions: {questions}"
    ),
    "review.run.confirm": (
        "Confirm {action} all pending proposals for {phase}?\n{proposals}\nReference: {reference}"
    ),
    "review.run.empty": "No pending proposals in this phase review.",
    "review.run.stale": "Review changed; request the decision again.",
    "review.run.decided": "Auditor confirmed the decision for {count} proposals.",
    "review.run.rejection_reason": "Rejected by auditor in whole-run review",
    "review.run.retry_confirm": (
        "Permit a new assistant proposal for rejected item {item}? Reference: {reference}"
    ),
    "review.run.retry_saved": "The auditor authorized a new proposal for {item}.",
    "review.relation.instructions": (
        "Consult each framework control with framework_control; propose each related one with "
        "review_relation_propose (supported, contradicted or not_determinable). "
        "Cite phase item and finding ids, not framework text as evidence. "
        "A contradiction needs a proposed or accepted finding. Record unrelated ids only "
        "with review_annex_record once per run. Relations are proposals until auditor-confirmed. "
        "Never issue a compliance verdict."
    ),
    "review.relation.reference": "Loaded framework reference: {framework}, {version}. IDs: {ids}",
    "review.relation.saved": "Assistant relation proposed for {requirement}.",
    "review.relation.annex_saved": "Framework controls not reviewed (ids only): {ids}",
    "review.relation.missing": "Relation is no longer pending in this run.",
    "review.relation.confirm": (
        "Confirm {action} relation {requirement}? State: {state}; explanation: "
        "{explanation}. Reference: {reference}"
    ),
    "review.relation.decided": "Auditor confirmed the relation decision for {requirement}.",
    "review.relation.summary": (
        "Relations pending: {pending}\nRelations accepted: {accepted}\n"
        "Relations rejected: {rejected}\nFramework controls not reviewed (ids only): {annex}"
    ),
    "framework.dialog": (
        "Framework reference for this phase (not client evidence). {existing}\n"
        "Expected format and synthetic example:\n{schema}\n{focus_rule}\n"
        "Choose replace with a local JSON path, reuse, or without to continue."
    ),
    "framework.focus_rule": (
        "Focus rule: item and finding proposals use the top-level review_focus; a control "
        "with its own review_focus limits only its relations to that focus."
    ),
    "framework.open_run_refused": (
        "Framework reference not loaded or replaced: a review run is open for this phase. "
        "Finish it (every proposal decided) or end it with review_run_end, then load the "
        "reference and start a new automatic phase review."
    ),
    "review.run.end_confirm": (
        "End the open review run for this phase? Undecided proposals stay pending and can "
        "still be decided. Afterwards a framework reference may be loaded and a new "
        "automatic phase review started."
    ),
    "review.run.ended": "Review run ended. Undecided proposals stay pending.",
    "review.run.none_open": "No review run is open for this phase.",
    "framework.existing": "A reference is already loaded; reuse or replace it.",
    "framework.missing": "No reference is loaded.",
    "framework.bundled": "Bundled reference for this phase: {path}",
    "framework.bundled_changed": (
        "The bundled reference changed since it was loaded for this phase: reuse keeps the "
        "loaded copy; replace loads the new one."
    ),
    "framework.mismatch": (
        "Framework reference {framework} version {version} differs from project framework "
        "{expected}. Load anyway?"
    ),
    "framework.without": "Continuing without a framework reference.",
    "framework.no_framework": (
        "This project has no framework, so the review continues without a normative reference. "
        'To set one, run `drystone project framework {slug} "PCI DSS v4.0.1"`, then start the '
        "review again."
    ),
    "framework.not_offered": (
        "Framework reference dialog not shown: no reference choice was made, so no review run "
        "was started. Start the automatic phase review again from a client that shows the dialog."
    ),
    "framework.confirmation_unavailable": (
        "This client cannot show the auditor a confirmation dialog, so nothing was loaded or "
        "started. Use a client that supports confirmation dialogs."
    ),
    "review.reference_not_started": (
        "Automatic phase review not started: the framework reference dialog was cancelled. "
        "Answer it with replace, reuse or without to start the review."
    ),
    "review.snapshot_used": "Evidence snapshot used: {snapshot} (the current full snapshot).",
    "review.citation_not_current": (
        "Notice: cites {snapshots}, which is not the current full snapshot {current}; "
        "that data may be from another date."
    ),
    "framework.reused": "Existing framework reference reused.",
    "framework.loaded": "Framework reference loaded.",
    "framework.error": (
        "Invalid framework reference at {path} (framework control id: {requirement_id}): {reason}."
    ),
    "framework.reason.object": "expected an object",
    "framework.reason.unknown": "unknown field",
    "framework.reason.required": "required field missing",
    "framework.reason.nonempty": "expected a non-empty string",
    "framework.reason.nonempty_list": "expected a non-empty list",
    "framework.reason.duplicate": "duplicate id",
    "framework.reason.string": "expected a string",
    "framework.reason.list": "expected a list",
    "framework.reason.missing": "no saved reference",
    "framework.reason.replace": "saved reference is invalid; replace it with a valid JSON file",
    "framework.write_failed": "Framework reference could not be saved; nothing was loaded.",
    "framework.reason.unreadable": "unreadable file",
    "framework.reason.empty": "empty file",
    "framework.reason.oversized": "file exceeds 2 MB",
    "framework.reason.invalid": "invalid JSON or unreadable file",
    "framework.none": "No framework reference is loaded; do not answer from memory.",
    "framework.no_match": "No matching framework control in the loaded reference.",
    "framework.invalid_query": "Enter a non-empty query and a valid page and page size.",
    "framework.label": (
        "Framework reference (not client evidence): {framework}, version {version}, phase {phase}"
    ),
    "transfer.gpg_missing": "gpg is not installed",
    "transfer.gpg_failed": "gpg encryption/decryption failed",
    "transfer.not_passphrase_encrypted": "The file is not a passphrase-encrypted snapshot export",
    "transfer.capture_time_invalid": "A snapshot's capture time is invalid or in the future",
    "transfer.no_finished_full": "No finished full evidence snapshot",
    "transfer.inventory_missing": "Linked inventory is missing",
    "transfer.duplicate_records": "Duplicate snapshot records",
    "transfer.unfinished": "Snapshot is unfinished or unsafe",
    "transfer.integrity_failed": "Snapshot integrity failed",
    "transfer.role_mismatch": "Snapshot role mismatch",
    "transfer.identity_mismatch": "Snapshot identity mismatch",
    "transfer.output_exists": "Output already exists: {path}",
    "transfer.pack_failed": "Cannot pack snapshot",
    "transfer.unsafe_file": "Unsafe snapshot file",
    "transfer.unsafe_path": "Unsafe archive path",
    "transfer.invalid_descriptor": "Invalid descriptor",
    "transfer.invalid_archive": "Invalid archive format (plain tar required)",
    "transfer.outside_layout": "File outside snapshot layout",
    "transfer.unsafe_entry": "Unsafe archive entry",
    "transfer.archive_limit": "Archive limit exceeded",
    "transfer.duplicate_entry": "Duplicate archive entry",
    "transfer.unsupported_descriptor": "Unsupported descriptor",
    "transfer.account_partition_mismatch": "Account or partition mismatch",
    "transfer.invalid_list": "Invalid snapshot list",
    "transfer.folder_mismatch": "Snapshot folders mismatch",
    "transfer.invalid_record": "Invalid snapshot record",
    "transfer.invalid_name": "Invalid snapshot name",
    "transfer.descriptor_mismatch": "Snapshot descriptor mismatch",
    "transfer.invalid_role": "Invalid snapshot role",
    "transfer.family_mismatch": "Snapshot family mismatch",
    "transfer.regions_mismatch": "Regions mismatch",
    "transfer.invalid_logbook": "Invalid logbook",
    "transfer.unsafe_directory": "Unsafe snapshots directory",
    "transfer.name_conflict": "Snapshot name conflict",
    "transfer.export_success": "Snapshot export: {path}",
    "transfer.import_success": "Imported: {imported}; already present: {skipped}",
    "transfer.invalid_target": "Choose an existing project or --new, not both",
    "update.available.checkout": (
        "A newer Drystone release is available ({new}; you have {current}). "
        "Update with: git -C {path} pull && uv tool install --editable {path} --reinstall"
    ),
    "update.available.release": (
        "A newer Drystone release is available ({new}; you have {current}): {url}"
    ),
    "transfer.invalid_project_name": "Invalid imported project name",
    "transfer.project_exists": "Project {name} already exists",
    "transfer.project_creation_failed": "Imported project could not be created",
    "transfer.imported_project": (
        "Imported project: capture on the computer with access and import the new snapshot here; "
        "AWS capture, retry and live checks are unavailable."
    ),
    "transfer.imported_status": "Imported project (offline; capture on the computer with access).",
    "exposure.count.undetermined": "not determined",
    "compute.outside_inventory": (
        "Enabled-region inventory outside the confirmed scope ({regions} regions): "
        "EC2 instances={instances}, Lambda functions={functions}, ECR repositories={repositories}, "
        "ECS clusters={ecs}, EKS clusters={eks}; {missing} source results missing or incomplete. "
        "These inventory counts do not verify workload configuration, roles, images, "
        "patches or scan coverage outside the confirmed scope. Evidence citations on this "
        "page are a bounded sample; consult the evidence index for every region and key."
    ),
    "inventory.count_basis.1.4": (
        "Resource counts in this table exclude AWS-created default network resources, "
        "including the main route table and default security group."
    ),
    "inventory.count_basis.1.5": (
        "Network counts include route tables and security groups created by default where "
        "listed; VPC rows describe non-default VPCs in the confirmed scope."
    ),
    "inventory.default_outside": (
        "The enabled-region inventory shows {count} regions with default VPCs outside "
        "the confirmed scope ({regions} enabled regions outside); their network detail "
        "is not verified."
    ),
    "segmentation.filters_empty": (
        "{region}: No metric filters were found (collected and empty); this neither proves "
        "nor rules out CloudWatch Logs usage. This is not a collection gap."
    ),
    "exposure.api.undetermined": (
        "Unauthenticated API count not determined where source collection is incomplete; "
        "the checked count below covers only classified routes."
    ),
    "exposure.policy.undetermined": (
        "External access findings not determined without an active analyzer and complete "
        "findings source; zero does not establish no external access."
    ),
    "exposure.edge.undetermined": (
        "Origin bypass not determined where routing or source data is unknown; "
        "the bypassable count below covers only confirmed bypasses."
    ),
    # Items 9.8, 9.9 and 9.12 (alert chains, notification reach and lead).
    "alert.yes": "yes",
    "alert.no": "no",
    "alert.count.confirmed": "confirmed",
    "alert.count.pending": "pending",
    "alert.family.access": "Access",
    "alert.family.identity": "Identity",
    "alert.family.log_tampering": "Log tampering",
    "alert.family.keys": "Keys",
    "alert.family.data": "Data",
    "alert.family.network": "Network",
    "alert.family.organization": "Organization",
    "alert.family.storage_policy": "Storage policy",
    "alert.family.unauthorized_calls": "Unauthorized calls",
    "alert.family.console_without_mfa": "Console without MFA",
    "alert.target.root_use": "root use",
    "alert.target.logging_changes": "logging changes",
    "alert.alarm.active": "active",
    "alert.alarm.inactive": "inactive (actions disabled)",
    "alert.alarm.missing": "missing",
    "alert.alarm.unverified": "not verified (metric math or dimensions)",
    "alert.action.topic": "own notification topic",
    "alert.action.outside": "outside the inventory (another account or another region)",
    "alert.action.mixed": "own topic and outside the inventory",
    "alert.action.non_sns": "not SNS (not a notification)",
    "alert.action.none": "none",
    "alert.topic.none": "no confirmed subscription",
    "alert.topic.single": "single destination",
    "alert.topic.unlinked": "no alarm linked",
    "alert.status.not_collected": "not collected",
    "alert.status.access_denied": "access denied",
    "alert.status.error": "error",
    "alert.status.malformed": "malformed",
    "alert.status.service_disabled": "service disabled",
    "alert.status.unknown": "unknown",
    "alert.filters_only": (
        "Filters: only exact region and resource_type (a family, item 9.8) are supported; "
        "item 9.12 takes no filters."
    ),
    "alert.resource_type.invalid": (
        "resource_type must be a family on item 9.8: access, identity, log_tampering, "
        "keys, data, network, organization, storage_policy, unauthorized_calls or "
        "console_without_mfa."
    ),
    "service_event.resource_type.invalid": (
        "resource_type must be a service event source type: db-instance, db-cluster, "
        "db-parameter-group, db-security-group, db-snapshot, db-cluster-snapshot, "
        "other or directory."
    ),
    "service_event.withheld": "Service event notification evidence withheld by the privacy gate.",
    "service_event.unavailable": "Service event notification evidence could not be read.",
    "alert.withheld": "Alert chain evidence withheld by the privacy gate.",
    "alert.unavailable": "Alert chain evidence could not be read.",
    "alert.no_rows": "No saved rows match the selection.",
    "alert.summary.alarm": (
        "Families with an active alarm and a notification action: {covered} of {total}. "
        "Root-use alarm: {root}. Logging-change alarm: {logging}. Chains reaching a "
        "confirmed subscription: {reach}."
    ),
    "alert.filters.alarm": (
        "Filters: exact region and/or resource_type (access, identity, log_tampering, "
        "keys, data, network, organization, storage_policy, unauthorized_calls or "
        "console_without_mfa). Filters change rows only."
    ),
    "alert.limits.alarm": (
        "Limits: a filter counts only if its pattern names an event of the family, an "
        "enabled alarm on its metric exists and that alarm has a notification action. "
        "Patterns are matched by event name, not evaluated. No log contents are read. "
        "Item 9.10 is required once phase 8 closes. Proposals cover "
        "root use and logging changes only. Unauthorized calls match UnauthorizedOperation "
        "or AccessDenied tokens; console without MFA requires both ConsoleLogin and MFAUsed "
        "tokens in the saved pattern. New families propose no findings."
    ),
    "alert.summary.topic": (
        "Notification topics: {topics}. With a confirmed subscription: {confirmed}. "
        "Without one: {none}. Single destination: {single}. Alarm actions outside the "
        "inventory: {outside}."
    ),
    "alert.limits.negated": "Negated names (!= or NOT) in a pattern never count as coverage.",
    "alert.limits.unverified": (
        "Not verified: alarms with metric math or dimensions, and alarm actions that are SNS "
        "topics of another account or region, are declared limits. No proposal is made for "
        "the root-use or logging-change targets they cover."
    ),
    "alert.filters.topic": "Filters: exact region only. Filters change rows only.",
    "alert.limits.topic": (
        "Limits: subscriptions are counted by state. Each one shows its protocol and minimised "
        "destination: the address, the last four digits of a phone number, the web host name or "
        "the endpoint ARN. Owners, subscription ARNs, URL paths, queries and user information "
        "are never shown. Topics of other accounts are not inventoried. A confirmed subscription "
        "does not show that anyone reads the messages. This item proposes no findings."
    ),
    "alert.lead.notice": (
        "Leads only, not findings: security contact and response procedure are process "
        "controls that configuration does not show."
    ),
    "alert.lead.summary": (
        "Leads only: this item proposes no findings. Ask the client for the security "
        "contact and the response procedure."
    ),
    "alert.lead.counts": (
        "Notification topics with a confirmed subscription: {confirmed} of {topics}. "
        "Chains with an active alarm and a notification action: {chains}."
    ),
    "alert.filters.lead": "Filters: none. This item takes no filters.",
    "alert.limits.lead": (
        "Limits: no security contact or response procedure is read from the account; "
        "configuration alone cannot show them."
    ),
    "alert.row.family_missing": (
        "{family} | {region} | no metric filter names a family event in this region"
    ),
    "alert.row.pattern": "Pattern | {family} | {region} | names a family event | root use: {root}",
    "alert.row.alarm": "Alarm | {family} | {region} | {state}",
    "alert.row.action": "Action | {family} | {region} | {action} | covered: {covered}",
    "alert.row.subscription": (
        "Subscription | {family} | {region} | {confirmed_label}={confirmed} | "
        "{pending_label}={pending}"
    ),
    "alert.row.topic": (
        "Topic | {region} | {name} | {confirmed_label}={confirmed} | "
        "{pending_label}={pending} | alarm links: {links} | {flags}"
    ),
    "alert.row.destination": (
        "Destination | {region} | {name} | protocol {protocol} | {state} | {destination}"
    ),
    "alert.destination.none": "not kept",
    "alert.destination.unknown": "unknown",
    "alert.row.outside": (
        "Alarm action | {region} | outside the inventory (another account, another region "
        "or not SNS): {count}"
    ),
    "alert.row.limit": "Limit | {region} | {evidence}: {status}",
    "alert.proposal.title": "Alert chain gap: {target}",
    "alert.proposal.missing": (
        "No metric filter for {target} has an active alarm with a notification action in "
        "the saved evidence."
    ),
    "alert.proposal.unconfirmed": (
        "Alarms for {target} notify no topic with a confirmed subscription in the saved evidence."
    ),
    # Items 9.6 and 9.7 (detection coverage and findings).
    "detection.none": "none",
    "detection.yes": "yes",
    "detection.no": "no",
    "detection.details": "Complete cited details: pages 2–{total}.",
    "detection.no_rows": "No saved rows match the selection.",
    "detection.filters_only": (
        "Filters: only exact region and resource_type are supported on items 9.6 and 9.7."
    ),
    "detection.resource_type.invalid": (
        "Unknown resource_type for this item; see the filter list in the item."
    ),
    "detection.withheld": "Detection evidence withheld by the privacy gate.",
    "detection.unavailable": "Detection evidence could not be read.",
    "detection.coverage.summary": (
        "Summary: {regions} enabled regions | GuardDuty enabled in {guard} | Security Hub "
        "enabled in {hub} | Config recorder enabled in {recorder} | regions with a "
        "service off and resources: {gaps} (medium findings proposed)"
    ),
    "detection.coverage.summary_in_scope": (
        "Summary: {regions} regions in scope | GuardDuty enabled in {guard} | Security Hub "
        "enabled in {hub} | Config recorder enabled in {recorder} | regions with a "
        "service off and resources: {gaps} (medium findings proposed)"
    ),
    "detection.coverage.filters": (
        "Filters: exact region and/or resource_type (guardduty, securityhub, config, "
        "config_delivery or config_aggregator). Filters change rows only; the summary and "
        "limits describe the account."
    ),
    "detection.coverage.limits": (
        "Limits: configuration presence only, read from saved evidence. Inspector is item "
        "6.8 and Macie items 7.12 and 7.13 and are not repeated here. Unreadable evidence "
        "is a limit, never a clean result. Resource identifiers, delivery buckets and "
        "finding text are never shown."
    ),
    "detection.findings.summary": (
        "Summary: {rows} rows | open CRITICAL or HIGH findings: {high} | Config rules "
        "non-compliant: {noncompliant}"
    ),
    "detection.findings.filters": (
        "Filters: exact region and/or resource_type (guardduty, securityhub or "
        "config_rules). Filters change rows only."
    ),
    "detection.findings.limits": (
        "Limits: aggregate counts only. Open means active with workflow NEW, NOTIFIED or an "
        "unrecognised status (UNKNOWN). Counts cover this account and region only; a "
        "delegated administrator or region aggregator adds no other account or region. "
        "Ages run from the creation date. No finding title, description, resource or "
        "address is read or shown. This item proposes no findings; whether anyone reviews "
        "them is a question for the client."
    ),
    "detection.row.guard": "GuardDuty | {region} | {state} | features: {features}",
    "detection.row.hub": "Security Hub | {region} | {state} | standards ready: {ready}",
    "detection.row.recorder": "AWS Config recorder | {region} | {state}",
    "detection.row.delivery": "Config delivery | {region} | {state} | channels: {channels}",
    "detection.row.aggregator": (
        "Config aggregator | {region} | aggregators: {count} | all regions: {all_regions}"
    ),
    "detection.row.resources": "Resources | {region} | {state}",
    "detection.row.resources_count": "present (count {count})",
    "detection.row.resources_none": "none saved",
    "detection.row.limit": "Limit | {region} | {evidence}: {status}",
    "detection.row.findings_guard": (
        "GuardDuty open findings | {region} | enabled detectors: {detectors} | by "
        "severity: {counts}"
    ),
    "detection.row.findings_hub": (
        "Security Hub | {region} | open by severity: {open} | open CRITICAL or HIGH by "
        "age: {high_ages} | active by type: {types} | active by workflow: {workflows} | "
        "active by age: {ages}"
    ),
    "detection.row.findings_rules": "Config rules | {region} | {counts}",
    "detection.state.enabled": "enabled",
    "detection.state.not_enabled": "not enabled",
    "detection.state.unknown": "unknown",
    "detection.state.not_configured": "not configured",
    "detection.state.delivering": "delivering",
    "detection.state.failing": "failing",
    "detection.status.not_collected": "not collected",
    "detection.status.access_denied": "access denied",
    "detection.status.error": "error",
    "detection.status.malformed": "malformed",
    "detection.status.service_disabled": "service disabled",
    "detection.status.unknown": "unknown",
    "detection.proposal.title": "Detection service off in a region with resources",
    "detection.proposal.row": "{region}: {services} off where {count} resources exist",
    # On-demand report labels (drystone/report).
    "report.iam.exact_filters": "Exact filters: {filters}",
    "report.title": "On-demand report",
    "report.draft": "Draft deliverable",
    "report.masked": "Account ids masked",
    "report.project": "Project",
    "report.name": "Name",
    "report.scope": "Scope",
    "report.state": "State",
    "report.row_range": "Rows {start}–{end}",
    "report.date": "Date",
    "report.snapshot": "Snapshot",
    "report.not_recorded": "not recorded",
    "report.index": "Index",
    "report.executive_summary": "Executive summary",
    "report.findings": "Findings",
    "report.evidence": "Evidence",
    "report.limits": "Limits",
    "report.agent_comment": "Agent comment",
    "report.agent_text": "Agent text",
    "report.citations": "Cited evidence",
    "report.full_data": "Full item data",
    "report.sources": "Sources",
    "report.table.yes": "Yes",
    "report.table.no": "No",
    "report.table.entries": "{count} entries",
    "report.table.field": "Field",
    "report.table.value": "Value",
    "report.view.caption.inventory": "Identity inventory",
    "report.view.caption.mfa": "Console users and MFA",
    "report.view.col.user": "User",
    "report.view.col.type": "Type",
    "report.view.col.console": "Console",
    "report.view.col.mfa": "MFA",
    "report.view.col.active_keys": "Active keys",
    "report.view.col.admin": "Admin",
    "report.view.col.direct_policies": "Direct policies",
    "report.view.class.person": "Person",
    "report.view.class.service": "Service",
    "report.view.class.third_party": "Third party",
    "report.table.capped": "showing {shown} of {total} rows",
    "report.view.caption.credentials": "Credential age",
    "report.view.caption.identities": "Inactive identities",
    "report.view.col.credential": "Credential",
    "report.view.col.status": "Status",
    "report.view.col.last_use": "Last use",
    "report.view.col.age": "Age (days)",
    "report.view.col.over": "Over threshold",
    "report.view.col.identity": "Identity",
    "report.view.col.console_use": "Console last use",
    "report.view.col.key_use": "Key last use",
    "report.view.col.unused": "Days unused",
    "report.view.credential.password": "Password",
    "report.view.credential.key": "Key {slot}",
    "report.view.status.enabled": "Enabled",
    "report.view.status.disabled": "Disabled",
    "report.view.status.active": "Active",
    "report.view.status.inactive": "Inactive",
    "report.view.status.unknown": "Unknown",
    "report.view.use.none": "No recorded use",
    "report.view.use.not_collected": "Not collected",
    "report.view.type.user": "User",
    "report.view.type.role": "Role",
    "report.readable_note": "No readable table for this item; the data is in Full item data.",
    "report.page": "Page {page} of {pages}",
    "report.notice.info": "Note",
    "report.notice.warning": "Warning",
    "report.notice.limit": "Limit",
    "report.row_cap": "showing {shown} of {total} rows; the item report has the rest",
    "report.row_cap_from": (
        "showing {shown} of {total} rows, from row {start}; the item report has the rest"
    ),
    "report.finding.accepted": "Accepted finding",
    "report.finding.to_revalidate": "To revalidate",
    "report.finding.provisional": "Provisional proposal",
    "report.finding.judgement": "Confirmed judgement",
    "report.finding.hypothesis": "Hypothesis (unconfirmed)",
    "report.finding.lead": "Lead",
    "report.finding.client_question": "Client question",
    "report.finding.not_applicable": "n/a",
    "diagram.context": "Active phase: {phase}\nActive item: {item}",
    "diagram.context_unset": "not set",
    "diagram.context_failed": "The diagram context is unavailable.",
    "diagram.created": "Diagram created: {path}",
    "diagram.list_empty": "No saved diagrams.",
    "diagram.list_header": "Saved diagrams ({count}):",
    "diagram.list_current": "current",
    "diagram.list_stale": "stale",
    "diagram.list_failed": "The diagram list is unavailable.",
    "diagram.project": "Diagram refused: the project is unavailable.",
    "diagram.type": "Diagram refused: select a supported native Archify diagram type.",
    "diagram.install": (
        "Diagram unavailable. Install Archify, Node.js and Chrome or Chromium. "
        "Set DRYSTONE_ARCHIFY to the Archify CLI and ARCHIFY_CHROME to the browser if needed."
    ),
    "diagram.repair": "Archify refused the diagram. Repair the candidate and try again.",
    "diagram.failed": "Diagram could not be created safely; no diagram was saved.",
    "diagram.refused": "Diagram refused. Repair these elements; no diagram was saved:",
    "diagram.shape": "expected a native Archify element or element list",
    "diagram.duplicate": "element id is duplicated",
    "diagram.unknown_field": "unknown top-level field for this diagram type",
    "diagram.missing_id": "no element with that id",
    "diagram.boundary_kind": (
        "use only region or security-group boundaries; draw VPCs and subnets as components "
        "inside the region boundary"
    ),
    "diagram.boundary_region": "a region boundary must name the cited AWS region",
    "diagram.boundary_group": "the citation does not identify the labeled security group",
    "diagram.boundary_group_ambiguous": "citations identify different security groups; use one id",
    "diagram.boundary_members": "the cited evidence does not show all boundary members",
    "diagram.uncited": "missing snapshot citation",
    "diagram.citation_shape": "expected a snapshot citation",
    "diagram.unavailable": "evidence is missing, uncollected or not in the current snapshot",
    "diagram.unsupported": "element is not shown in the cited evidence",
    "diagram.citation": "citation {index}: {reason}",
    "diagram.marking": "use inference or auditor_statement instead of citations",
    "diagram.marking_label": "a marked element needs a visible label",
    "diagram.links": "remove links, brand assets and repository sources",
    "diagram.external_url": (
        "remove links, brand assets and repository sources that contain URLs; "
        "URL schemes and protocol-relative references are not allowed in any field"
    ),
    "diagram.legend": "Evidence status",
    "diagram.inference": "Inference (not verified)",
    "diagram.auditor_statement": "Auditor statement (not verified)",
    "report.tool.created": "Report created: {path}",
    "report.tool.reopen_only": 'To open it: the Drystone panel\'s "Open last report" button, '
    "or drystone project reports {slug} --latest.",
    "report.tool.reopen": "Drystone opens it in the browser. To reopen it: the Drystone panel's "
    '"Open last report" button, or drystone project reports {slug} --latest.',
    "report.tool.items": "Items: {count}",
    "report.tool.blocks": "Blocks: {counts}",
    "report.tool.warnings": "Warnings:",
    "report.tool.failed": "Report not created: {reason}",
    "report.tool.empty": "There are no reports in this project.",
    "report.tool.list_header": "Reports ({count}):",
    "report.tool.snapshot": "snapshot",
    "report.tool.masked": "masked",
    "report.tool.state.current": "current",
    "report.tool.state.outdated": "outdated (facts, logbook or snapshot changed)",
    "report.tool.state.unknown": "unknown (sidecar missing or unreadable)",
    "report.error.blocks": "at most {count} free blocks are allowed",
    "report.error.filter_size": "a filter value must be at most {count} characters",
    "report.error.filter_chars": "a filter value must not contain control or invisible characters",
    "report.error.unsafe_scope": (
        "report scope contains an account id, email, IP address or credential; report not created"
    ),
    "report.error.repeated": "item ids must not be repeated: {ids}",
    "report.error.title": "the title must not contain an account id, in any written form",
    "report.error.free_text": "the free text is too large: at most {count} characters in total",
    "report.error.too_large": "the report is too large (over {mb} MB)",
    "report.error.page_budget": "over {pages} pages; use filters or a smaller item report",
    "report.error.time_budget": "over 90 seconds; use filters or a smaller report",
    "report.summary.remaining": "Remaining items and limits",
    "report.summary.findings_heading": "Among the main findings:",
    "report.summary.risk": "Risk level: {level}",
    "report.summary.level.high": "High",
    "report.summary.level.moderate": "Moderate",
    "report.summary.level.low": "Low",
    "report.summary.part.assessment": "overall assessment",
    "report.summary.part.recommendations": "recommendations",
    "report.summary.part.closing": "closing",
    "report.summary.no_highlights": "No notable findings were detected.",
    "report.highlight.active_keys": "{name} · {count} active access keys, no console",
    "report.highlight.admin_no_mfa": "{name} · administrator without MFA",
    "report.highlight.credential_age": (
        "{name} · {credential} · {days} days · threshold {threshold}"
    ),
    "report.highlight.unused": "{name} · {days} days unused · threshold {threshold}",
    "report.error.summary_no_highlights": (
        "this scope has no highlights, so the executive summary has only an assessment "
        "and a closing: no findings or recommendations"
    ),
    "report.error.summary_points": (
        "the executive summary needs at least one main finding naming a highlight id; ids "
        "of this scope: {ids}"
    ),
    "report.error.summary_highlight": "unknown highlight id {id}; allowed ids: {ids}",
    "report.error.summary_repeated": (
        "highlight {id} is used more than once in the executive summary"
    ),
    "report.error.summary_proposals": (
        "a proposed finding of medium severity or higher must be named by a main finding; "
        "highlight ids not named: {ids}"
    ),
    "report.error.summary_part": "the executive summary needs its {part} part",
    "report.error.summary_risk": (
        "the executive summary names the risk level {named}, but the risk level of this "
        "scope is {level}; remove that wording"
    ),
    "report.tool.highlights": (
        "Highlights of this scope, most severe first. Each main finding of the executive "
        "summary names the highlight ids it rests on, in your wording."
    ),
    "report.tool.highlights_none": (
        "No highlights in this scope: the executive summary has only an assessment and a closing."
    ),
    "report.tool.risk": "Risk level of this scope: {level}. Your text names no other level.",
    "report.counter.findings": "findings",
    "report.counter.evidence_collected": "evidence collected",
    "report.counter.evidence_not_collected": "evidence not collected or with error",
    "report.note.agent_added": (
        "added by the agent: not relevant by its findings, shown on its cited comment"
    ),
    "report.note.more_relevant": "and {count} more relevant items; ask for them separately",
    "report.note.without_relevant": "{count} items without relevant points",
    "report.note.not_collected": (
        "limits: {count} items not collected or with error; per-item completeness is not "
        "evaluated in this summary, ask for the item detail to see it"
    ),
    "report.error.detail": "detail must be summary or full",
    "report.error.summary_scope": (
        "detail summary takes no filters or row offset; ask for detail full for item pages"
    ),
    "report.error.filter_items": (
        "filters apply only to items {accepted}; these items do not accept them: {items}. "
        "The report can be created without filters."
    ),
    "report.error.filter_items_none": (
        "no item accepts these filters: {items}. The report can be created without filters."
    ),
    "report.error.filter_phases": (
        "no item of {phases} accepts these filters. The report can be created without filters."
    ),
    "report.error.summary_findings": "detail summary always lists findings; keep include_findings",
    "report.error.added": "the agent can add only one item to a summary",
    "report.error.phases_scope": "give one scope: items, one phase, a list of phases or all phases",
    "report.error.phases_repeated": "phase ids must not be repeated: {phases}",
    "report.error.phase_unknown": "phase is unknown or not available yet: {phase}",
    "report.error.full_phases": "several phases are summary only; detail full is for one phase",
    "report.error.phase_block": "a phase block needs several phases in the request",
    "report.error.summary_required": (
        "the report needs one executive summary block (free block type executive_summary) "
        "with an assessment, main findings, recommendations and a closing"
    ),
    "report.error.summary_once": "a report has one executive summary block, not more",
    "report.error.summary_placed": "the executive summary takes no item and no phase",
    "report.error.summary_conclusion": (
        "in a phase summary the executive summary replaces the general conclusion: "
        "send no free paragraph without item or phase"
    ),
    "report.error.phase_outside": "block names a phase outside the report scope: {phase}",
    "report.error.phase_and_item": "a block goes to one item or one phase, not both",
    "report.error.not_shown": "the comment names an item the summary does not show: {item}",
    "report.warning.missing_comment": "item has no agent comment: {title}",
    "report.warning.foreign_number": (
        "agent comment contains a number not found in the item data, its citations, "
        "the report counts or the saved status: {number}"
    ),
    "report.warning.foreign_number_free": (
        "agent text contains a number not found in the item data, the report counts "
        "or the saved status: {number}"
    ),
    "data.credentials.summary": "Summary: {count} markers match the filters.",
    "data.credentials.summary_one": "Summary: 1 marker matches the filters.",
    "data.credentials.complete": "Coverage complete.",
    "data.credentials.incomplete": (
        "Coverage incomplete: {unread} of {total} source-regions not fully read."
    ),
    "data.credentials.scope_unverified": "Enabled regions unverified; counts show known scope.",
    "data.credentials.ordinals": "Equal saved markers are counted separately by ordinal.",
    "data.credentials.filters": (
        "Filters: exact region and/or resource_type (source code below). Filters affect markers "
        "only; coverage always describes the account."
    ),
    "data.credentials.privacy": (
        "The audit reads plain-text parameter values (String and StringList) in memory and "
        "saves none. It never follows references to managed secret values or reads those values. "
        "This item shows only source, kind, length, and validated resource, field and path."
    ),
    "data.credentials.outside": (
        "Sources out of scope: application platforms, API stages, orchestration definitions, "
        "Glue arguments, tags and descriptions."
    ),
    "data.credentials.never": "Never searched: code, static files and image layers.",
    "data.credentials.read_limits": (
        "Limits: values over 16,384 characters, oversized boot payloads and reserved SSM names "
        "starting with aws or ssm after the leading slash are skipped (partial). Unsupported "
        "boot data and masked CloudFormation NoEcho parameters are unreadable. Embedded encodings "
        "such as base64 file contents in cloud-init are not searched."
    ),
    "data.credentials.signals": (
        "Markers suggest, but do not prove, exposed credentials (provisional high). Zero markers "
        "does not establish that configuration is clean or that the item is not applicable. "
        "Record false positives by discarding the finding with a reason, without quoting a value."
    ),
    "data.credentials.scope": "Enabled-region evidence: {status}.",
    "data.credentials.manager.present": (
        "AWS Secrets Manager is in use in the saved inventory. Confirm it is approved for the "
        "workload and use managed references instead of plaintext."
    ),
    "data.credentials.manager.empty": (
        "AWS Secrets Manager: no managed secrets were listed. Ask which manager is approved; "
        "saved evidence does not establish whether another manager is in use."
    ),
    "data.credentials.manager.unknown": (
        "AWS Secrets Manager usage could not be determined. Ask which manager is approved; "
        "do not infer absence from incomplete evidence."
    ),
    "data.credentials.manager_gaps": "AWS Secrets Manager inventory limits: {counts}.",
    "data.credentials.coverage_summary": (
        "Saved coverage by source (region counts): Read / Partial / Not read. Not collected "
        "includes legacy snapshots without marker evidence."
    ),
    "data.credentials.by_source": (
        "{code}: {read} / {partial} / {unread}; markers matched: {matched}"
    ),
    "data.credentials.gaps": "Coverage limits by source and region (totals): {counts}.",
    "data.credentials.partial": (
        "Skipped: {oversized_values} oversized values or payloads; "
        "{reserved_parameter_names} reserved names."
    ),
    "data.credentials.review_limits": (
        "Review limit: {cap} saved markers per source and region. Only conservative names "
        "are shown (fields up to 64 characters, SSM paths up to 255); "
        "token-like names are withheld."
    ),
    "data.credentials.markers_omitted": (
        "{count} markers omitted beyond the {cap} per-source, per-region review limit."
    ),
    "data.credentials.marker_omitted": (
        "1 marker omitted beyond the {cap} per-source, per-region review limit."
    ),
    "data.credentials.key_repair": (
        "7.7: Repair the key file .credential-marker-key to enable credential proposals. "
        "Restore the original key if proposals already exist."
    ),
    "data.credentials.key_lost": (
        "7.7: Decisions are not stable after key loss. Credential proposals are paused; "
        "restore the original .credential-marker-key. No replacement key was created."
    ),
    "data.credentials.details": "Preview below. See pages 2–{total} for all cited detail.",
    "data.credentials.coverage": "Coverage | {source} | {region} | {status}",
    "data.credentials.marker": (
        "Marker | {location} | {kind} | {length} characters | "
        "Resource: {resource} | Field: {field} | Path: {path}"
    ),
    "data.credentials.marker_preview": "Marker | {location} | {kind} | {length} characters",
    "data.credentials.location_unavailable": "[unavailable]",
    "data.credentials.finding_title": "Plaintext credential marker in configuration",
    "data.credentials.finding_description": (
        "Provisional high severity: verify this marker without sharing a value. "
        "If it is a false positive, discard this proposal with a reason."
    ),
    "data.credentials.withheld": "Credential marker review withheld by the privacy gate.",
    "data.credentials.unavailable": "Saved credential markers unavailable; coverage is unknown.",
    "data.credentials.source.lambda": "Lambda environment variables",
    "data.credentials.source.ec2_instance": "EC2 instance boot data",
    "data.credentials.source.ec2_template": "EC2 launch template boot data",
    "data.credentials.source.ecs": "ECS task definition variables",
    "data.credentials.source.batch": "Batch job definition variables and parameters",
    "data.credentials.source.codebuild": "CodeBuild plaintext variables",
    "data.credentials.source.cloudformation": "CloudFormation stack parameters",
    "data.credentials.source.ssm": "SSM plaintext parameters",
    "data.credentials.source.regions": "Enabled-region inventory",
    "data.credentials.source.secretsmanager": "AWS Secrets Manager inventory",
    "data.credentials.kind.AWS access key ID": "AWS access key ID",
    "data.credentials.kind.AWS secret access key": "AWS secret access key",
    "data.credentials.kind.AWS session token": "AWS session token",
    "data.credentials.kind.Anthropic API key": "Anthropic API key",
    "data.credentials.kind.GitHub token": "GitHub token",
    "data.credentials.kind.GitLab token": "GitLab token",
    "data.credentials.kind.Google API key": "Google API key",
    "data.credentials.kind.JWT": "JWT",
    "data.credentials.kind.PEM private key": "PEM private key",
    "data.credentials.kind.Slack token": "Slack token",
    "data.credentials.kind.Stripe key": "Stripe key",
    "data.credentials.kind.URL userinfo": "URL userinfo",
    "data.credentials.kind.authorization value": "authorization value",
    "data.credentials.kind.bearer token": "bearer token",
    "data.credentials.kind.credential-like field": "credential-like field",
    "data.credentials.kind.high-randomness string": "high-randomness string",
    "data.credentials.kind.long base64 token": "long base64 token",
    "data.credentials.kind.secret field": "secret field",
    "data.credentials.kind.session token": "session token",
    "data.secrets.summary": (
        "Summary: {secrets} secrets; {parameters} parameters ({plain} plaintext, "
        "{secure} SecureString)."
    ),
    "data.secrets.signals": (
        "Proposals of provisional severity (secret counts): open policies {public}; external "
        "accounts to confirm {external}; rotation off or overdue {rotation}."
    ),
    "data.secrets.filters": (
        "Filters: exact region, resource_type (secret or parameter), resources (name, displayed "
        "ID, ARN or KMS reference). Limits are not filtered."
    ),
    "data.secrets.privacy": (
        "Limits: legacy evidence may hold text this item does not show. This item does not show "
        "parameter values; secret values are never read. Parameter type alone does not establish "
        "sensitivity."
    ),
    "data.secrets.access_limit": (
        "Policy declarations do not establish effective access. Review conditions and confirm "
        "named accounts; organization evidence establishes only the management account "
        "relationship. Key references are context, not findings."
    ),
    "data.secrets.rotation_limit": (
        "Rotation is assessed as of capture. Missing dates and unsupported schedules are unknown; "
        "checks skip replicas, service-managed and pending-deletion secrets. The function "
        "reference does not prove execution."
    ),
    "data.secrets.usage_limit": (
        "A recorded access 90 or more days ago is a review lead, not proof of disuse. "
        "A missing date does not mean never accessed."
    ),
    "data.secrets.scope": "Enabled regional coverage: {status}.",
    "data.secrets.gaps": "Limits for {key}: {counts}.",
    "data.secrets.unknowns": (
        "Limits (secrets): unknown rotation assessment {rotation}, no rotation function shown "
        "while enabled {functions}, unknown key {keys}, unknown access date {accesses}, "
        "uncertain policy scope {policies}."
    ),
    "data.secrets.not_applicable": (
        "Proposed not applicable: verified regional listings contain no secrets or parameters."
    ),
    "data.secrets.no_rows": "No matching secrets or parameters in the saved evidence.",
    "data.secrets.details": "Preview below. See pages 2–{total} for all cited detail.",
    "data.secrets.coverage": "Evidence coverage | {key} | {region} | {status}",
    "data.secrets.secret": (
        "Secret | {region} | {name} | Rotation: {rotation} ({age}); interval {interval}; "
        "last rotation {last} | KMS: {key} | Last access: {access} ({usage})"
    ),
    "data.secrets.function": "Rotation function | {region} | {name} | {function}",
    "data.secrets.function_missing": "No ARN reported by DescribeSecret",
    "data.secrets.policy": (
        "Resource policy | {region} | {name} | {status} | Open: {public} | "
        "External accounts to confirm: {external} | {review}"
    ),
    "data.secrets.external_account": "External account to confirm | {region} | {name} | {account}",
    "data.secrets.declaration": (
        "Policy declaration | {region} | {name} | #{statement} | {effect} | {field}: {value}"
    ),
    "data.secrets.detail_status": "Secret detail coverage | {region} | {name} | {status}",
    "data.secrets.parameter": "Parameter | {region} | {name} | {kind} | KMS: {key}",
    "data.secrets.type.String": "String (plaintext)",
    "data.secrets.type.StringList": "StringList (plaintext)",
    "data.secrets.type.SecureString": "SecureString (encrypted)",
    "data.secrets.type.unknown": "Unknown type",
    "data.secrets.age.not_checked": "not assessed for this secret",
    "data.secrets.age.unknown": "freshness unknown",
    "data.secrets.age.current": "within interval",
    "data.secrets.age.overdue": "overdue",
    "data.secrets.age.off": "not configured",
    "data.secrets.on": "enabled",
    "data.secrets.off": "disabled",
    "data.secrets.unknown": "unknown",
    "data.secrets.default_key": "AWS-managed default",
    "data.secrets.key_default": "{key} (AWS-managed default)",
    "data.secrets.key_external": "{key} (external key account {account}; configuration only)",
    "data.secrets.days": "{days} days",
    "data.secrets.unused": "no recent access",
    "data.secrets.recent": "recent access recorded",
    "data.secrets.absent": "Confirmed absent",
    "data.secrets.not_found": "Secret not found during capture",
    "data.secrets.pending_deletion": "Collection blocked by pending deletion",
    "data.secrets.parse_error": "Invalid policy document",
    "data.secrets.shown": "declared",
    "data.secrets.not_shown": "not established",
    "data.secrets.manual": "manual review required",
    "data.secrets.effect.Allow": "Allow",
    "data.secrets.effect.Deny": "Deny",
    "data.secrets.selector.Principal": "Principal",
    "data.secrets.selector.NotPrincipal": "Excluded principal",
    "data.secrets.selector.Action": "Action",
    "data.secrets.selector.NotAction": "Excluded action",
    "data.secrets.finding.public.title": "Secret resource policy open to any principal",
    "data.secrets.finding.public.description": (
        "The saved policy declares an open grant on this secret. This does not establish "
        "effective access. The severity is provisional."
    ),
    "data.secrets.finding.external.title": "Secret shared with an external account to confirm",
    "data.secrets.finding.external.description": (
        "The saved policy declares access for account {account}, with no known relationship in "
        "the evidence. Confirm the relationship before accepting this provisional proposal."
    ),
    "data.secrets.finding.rotation.title": "Secret rotation disabled or overdue",
    "data.secrets.finding.rotation.description": (
        "At capture, rotation was disabled or had not occurred within the configured interval "
        "for this secret. The severity is provisional."
    ),
    "data.secrets.withheld": "Managed secrets review withheld by the privacy gate.",
    "data.secrets.unavailable": "Saved managed secret metadata unavailable; coverage is unknown.",
    "data.routes.summary": (
        "Summary: {stores} stores; {signals} declared signals; {identities} named IAM identities."
    ),
    "data.routes.counts": (
        "Signals by route: direct={direct}; administrative={administrative}; indirect={indirect}."
    ),
    "data.routes.filters": (
        "Exact filters: resources (saved store IDs), identity (name, kind/name, ARN or declared "
        "principal), route (direct, administrative, indirect), region, resource_type."
    ),
    "data.routes.scope": (
        "Sensitivity scope: all inventoried stores; no affirmative declarations. "
        "Hints and prose do not select stores."
    ),
    "data.routes.sensitive_scope": (
        "Scope: declared-sensitive stores only (matched={count}; unmatched={unmatched}). "
        "Only affirmative typed declarations select stores; no or unresolved does not qualify."
    ),
    "data.routes.signal_limit": (
        "Limits: a route is a declared signal. It does not establish effective access; zero "
        "signals do not establish that nobody can read or decrypt. Wildcards and account "
        "principals are not expanded into identities."
    ),
    "data.routes.selector_limit": (
        "5.10: matches positive resource selectors, not NotAction, NotResource, NotPrincipal or "
        "policy variables. Conditions, Deny, trust, boundaries, SCPs, session policies and other "
        "layers are not combined into an access decision."
    ),
    "data.routes.store_limit": (
        "The 5.10 vocabulary covers S3, DynamoDB and the RDS Data API here. Database logins, "
        "ACLs, access points and other reads are not assessed. Keys, secrets and parameters "
        "are not stores (7.3, 7.4, 7.6)."
    ),
    "data.routes.key_limit": (
        "Decryption joins explicit local KMS references and saved aliases, not implicit defaults, "
        "external, historical or per-object keys or actual service use."
    ),
    "data.routes.workload_limit": (
        "6.4: joins observed allowances to the saved runtime role. Permissions boundaries, SCPs, "
        "request context and required PassRole can limit coverage. No ECS agent-role, service "
        "or ECR deployment inference; no session, command-document or execution proof."
    ),
    "data.routes.catalog": (
        "Minimal vocabulary for administration ({path}): {actions}. "
        "A count of zero administrative signals does not establish that none exist. "
        "Access-point actions are not attributed to buckets."
    ),
    "data.routes.gaps": "Evidence gaps (coverage unknown or partial): {counts}.",
    "data.routes.gap_groups": (
        "Gaps: inventory={inventory}; IAM={iam}; key references={keys}; policies/grants={policies}."
    ),
    "data.routes.bucket_limit": (
        "Bucket inventory: unknown locations={unknown}; location evidence only={mismatch}."
    ),
    "data.routes.workload_coverage": "6.4 workload evidence gaps (counts): {counts}.",
    "data.routes.workload_gaps": "6.4 limits noted: {limits}.",
    "data.routes.workload_gap_detail": "6.4 limit | {description} | {count}",
    "data.routes.limit.boundaries": "Permissions boundaries",
    "data.routes.limit.scps": "SCPs",
    "data.routes.limit.identity": "IAM assignments or decisions",
    "data.routes.limit.passrole": "role associations or PassRole",
    "data.routes.limit.repositories": "repository policies",
    "data.routes.limit.request": "request context or selectors",
    "data.routes.limit.workload": "workload targets, associations or documents",
    "data.routes.store": "Store | {kind} | {region} | {resource} | {count} matching signals",
    "data.routes.row": (
        "Declared signal | {kind} | {region} | {resource} | {route} | {identity} | "
        "{action} | {target} | {declaration}"
    ),
    "data.routes.assigned": "Assigned policy",
    "data.routes.resource_policy": "Resource policy",
    "data.routes.grant": "KMS grant",
    "data.routes.workload": "Workload change allowance",
    "data.routes.statement": "Statement {number}",
    "data.routes.guarded": "Condition or constraint declared; not evaluated",
    "data.routes.selector.objects": "Object scope, not a bucket-level grant",
    "data.routes.selector.object_subset": "Object or prefix scope only; see cited policy",
    "data.routes.selector.index_subset": "Index scope only; see cited policy",
    "data.routes.account_delegation": "Delegation to IAM, not a grant to named identities",
    "data.routes.via": "Via {workload} | {role} | {action}",
    "data.routes.admin": "Administrative declarations",
    "data.routes.coverage": "Evidence gap | {key} | {region} | {status}",
    "data.routes.status.unavailable": "Unavailable",
    "data.routes.status.external_key": "External key not joined",
    "data.routes.status.outside confirmed regions": "Outside confirmed regions",
    "data.routes.status.missing": "Missing",
    "data.routes.status.denied": "Access denied",
    "data.routes.status.not readable from the audited account": "Unreadable from audited account",
    "data.routes.status.unreadable": "Unreadable",
    "data.routes.status.absent": "Absent",
    "data.routes.status.not_found": "Not found",
    "data.routes.status.parse_error": "Unreadable policy",
    "data.routes.status.pending_deletion": "Pending deletion",
    "data.routes.status.unsupported": "Unsupported",
    "data.routes.status.region_disabled": "Region disabled",
    "data.routes.details": "Pages 2–{total}: matching stores and routes, and evidence limits.",
    "data.routes.not_applicable": (
        "Proposed not applicable: verified inventory is empty for the covered store types."
    ),
    "data.routes.page_start": "Page out of range; numbering starts at 1.",
    "data.routes.filter_only": "Route filters are only supported on item 7.5.",
    "data.routes.withheld": "Access routes withheld by the privacy gate.",
    "data.routes.unavailable": "Saved access-route evidence unavailable; coverage is unknown.",
    "data.objective": "{fallback}",
    "data.milestone": "{fallback}",
    **{
        f"data.script.7.{number}.{field}": "{fallback}"
        for number in range(1, 14)
        for field in ("question", "why", "background")
    },
    "data.limits": (
        "Scope: This phase does not read object contents, database rows or secret values. "
        "See 2.6 and 2.9 for public exposure, phases 4 and 5 for permissions, and phase 9 "
        "for logging. Missing evidence is a limit, not a clean result."
        " Enabled regional coverage compares the saved inventory with the full capture's region "
        "scope; it does not verify individual reads."
    ),
    "data.inventory.summary": (
        "Summary: {count} inventoried stores match. Counts reflect saved evidence."
    ),
    "data.inventory.by_type": "By type (filter codes): {counts}",
    "data.sharing.summary": (
        "Summary: {routes} routes, {resources} resources, {accounts} external accounts "
        "in matching saved rows."
    ),
    "data.sharing.iam_trust_counts": (
        "The 7.11 count covers resource sharing only, not IAM role trust. Items 4.2, 4.7, "
        "4.8, 4.10 and 5.5–5.6 cover role trust: {total} distinct cross-account trusting "
        "accounts, including {management} verified organization management account(s) "
        "(internal trust, not third parties). Other accounts' membership is unverified. "
        "Trust declarations do not establish effective access."
    ),
    "data.sharing.iam_trust_unavailable": (
        "The 7.11 count covers resource sharing only; IAM role trust belongs to items "
        "4.2, 4.7, 4.8, 4.10 and 5.5–5.6. A verified IAM trust count is unavailable."
    ),
    "data.sharing.filters": (
        "Filters: exact region, resource_type (type code), resources (identifier or ARN), "
        "identity (account ID or named principal)."
    ),
    "data.sharing.public": "Public exposure: see phase 2, items 2.6 and 2.9.",
    "data.sharing.limits": (
        "These routes do not establish effective access. Conditions, denies, organization and "
        "wildcard principal or negated selectors are not evaluated. Unnamed accounts are not "
        "inferred. Older captures may lack sharing evidence. Other accounts in the same "
        "organization are not identified. Resource path, prefix and index scope is not "
        "evaluated, so a listed route can appear broader than the policy declares."
    ),
    "data.sharing.out_of_scope": (
        "Access point policies are linked to buckets when ownership is supported. Access "
        "Analyzer coverage depends on its trust zone and active analyzers. Other resource types, "
        "ACL account mappings, AMI organization shares and backup vault policies are not "
        "independently reviewed here."
    ),
    "data.sharing.findings": (
        "Confirm the relationship and intent with the client. Only keys or secrets with no "
        "known relationship are provisional medium findings. See 7.4 for key policy findings."
    ),
    "data.sharing.kinds": "By type (filter codes): {counts}.",
    "data.sharing.scope": "Limit: enabled regional scope was not fully verified.",
    "data.sharing.destination_unknown": (
        "Limit: replication destination owner unverified for {count} enabled rules."
    ),
    "data.sharing.gaps": "Coverage limits by status (captures): {counts}.",
    "data.sharing.affected": "Affected sources (captures): {keys}.",
    "data.sharing.not_applicable": (
        "Proposed not applicable for the reviewed sources only: no resources found there. "
        "This does not cover EBS volumes, RDS databases, EFS file systems, ECR repositories, "
        "SQS queues, SNS topics, SSM parameters or AWS Backup vaults."
    ),
    "data.sharing.zero_routes": "No routes listed does not establish that nothing is shared.",
    "data.sharing.deny_withheld": (
        "Policy-based proposal withheld because the policy contains Deny statements"
    ),
    "data.sharing.row": (
        "Route | {region} | {kind} | {resource} | external account: {account} | "
        "{route} | {relationship}"
    ),
    "data.sharing.details": "Details: pages 2–{total} show all matching routes and saved coverage.",
    "data.sharing.coverage": "Coverage | {key} | {region} | {status}",
    "data.sharing.principal": "Principal: {value}",
    "data.sharing.target": "Destination: {value}",
    "data.sharing.bucket": "Associated bucket: {value}",
    "data.sharing.known": "known organization management account",
    "data.sharing.confirm": "confirm relationship",
    "data.sharing.snapshot_permission": "snapshot volume creation permission",
    "data.sharing.image_permission": "image launch permission",
    "data.sharing.restore_permission": "snapshot restore permission",
    "data.sharing.resource_policy": "resource policy declaration",
    "data.sharing.key_policy": "key policy declaration",
    "data.sharing.access_point_policy": "access point policy declaration",
    "data.sharing.replication": "enabled bucket replication rule",
    "data.sharing.analyzer": "active Access Analyzer signal",
    "data.sharing.finding_title": "Keys or secrets shared with external accounts",
    "data.sharing.finding_description": (
        "Saved evidence names external accounts without a verified relationship: {resources}. "
        "Confirm the relationship and intent with the client. Severity is provisional."
    ),
    "data.sharing.withheld": "Sharing review withheld by the privacy gate.",
    "data.sharing.unavailable": "Saved sharing evidence unavailable; coverage is unknown.",
    "data.key_policies.summary": (
        "Summary: {keys} keys; {policies} policy-principal rows; {grants} grants; "
        "{overlaps} exact duty overlaps; {stale} possibly stale rows."
    ),
    "data.key_policies.filters": (
        "Filters: exact region; resources (key ID or ARN); identity (principal identifier "
        "or named external account ID); resource_type (policy or grant)."
    ),
    "data.key_policies.declarations": (
        "Limits: declarations, not effective access. Duty overlap compares identical named "
        "principals only; roles, account delegation and wildcards are not expanded. IAM, "
        "conditions, exclusions and possible Deny conflicts require review. Action patterns "
        "are shown as matching known KMS actions. Unmatched local IAM IDs may be stale, not "
        "confirmed deleted. Check ownership and intended grant constraints with the client."
    ),
    "data.key_policies.legacy": (
        "Limits: legacy evidence may hold text this item does not show. The item omits policy "
        "text, condition values and grant constraint payloads. Missing or partial reads are "
        "not verified absence; the legacy format cannot certify individual page shapes."
    ),
    "data.key_policies.findings": (
        "Only open wildcard policy declarations and sharing with external accounts without a "
        "recorded relationship are provisional findings. Confirm external relationships; "
        "saved organization evidence can identify only its management account here."
    ),
    "data.key_policies.scope": "Enabled regional coverage: {status}.",
    "data.key_policies.gaps": "Limits for {key} (capture counts): {counts}.",
    "data.key_policies.key_gaps": "Limits in per-key reads: {counts}.",
    "data.key_policies.not_applicable": (
        "Proposed not applicable: verified account-wide absence of KMS keys."
    ),
    "data.key_policies.coverage": "Evidence coverage | {key} | {region} | {status}",
    "data.key_policies.details": "Details: pages 2–{total} show all matching rows and coverage.",
    "data.key_policies.key": (
        "Key | {region} | {key} | State: {state} | Policies: {policies} | Grants: {grants} | "
        "{separation}{imported}"
    ),
    "data.key_policies.policy": (
        "Policy | {region} | {key} | Policy {policy}, statement {statement}: {effect} | "
        "{principal_selector}: {principal} | {action_selector}: {actions}"
    ),
    "data.key_policies.grant": "Grant | {region} | {key} | {grant} | {principal} | {actions}",
    "data.key_policies.overlap": "Exact duty overlap shown",
    "data.key_policies.no_overlap": "No exact overlap shown in these rows",
    "data.key_policies.overlap_row": "Overlapping duties | {key} | {principal}",
    "data.key_policies.retiring": "Retiring principal: {value}",
    "data.key_policies.issuing": "Issuing account: {value}",
    "data.key_policies.date": "Created: {value}",
    "data.key_policies.constraints": "Constraint types: {value}",
    "data.key_policies.constraints_present": "constraints reported",
    "data.key_policies.imported": " | Review imported material",
    "data.key_policies.admin": "declared administration",
    "data.key_policies.use": "declared key use",
    "data.key_policies.destructive": "review destructive permissions",
    "data.key_policies.imported_delete": "review deletion of imported material",
    "data.key_policies.unrestricted_admin": "review unrestricted administration",
    "data.key_policies.sensitive": "review sensitive operations",
    "data.key_policies.unconstrained": "review unconstrained grant delegation",
    "data.key_policies.check_delegation": "review delegation despite constraints",
    "data.key_policies.account_delegation": "local account delegation; not an individual identity",
    "data.key_policies.wildcard_review": "wildcard declaration requires review",
    "data.key_policies.open": "open wildcard declaration",
    "data.key_policies.external_account": "external account; confirm relationship",
    "data.key_policies.management_account": (
        "known organization management account; confirm intended sharing"
    ),
    "data.key_policies.different_partition": "different partition; confirm selector",
    "data.key_policies.identity_unknown": "local identity not verified",
    "data.key_policies.identity_saved": "saved local identity",
    "data.key_policies.possibly_stale": "possibly stale; not found in saved local IAM",
    "data.key_policies.transport_only": "transport condition only",
    "data.key_policies.conditional": "condition present; effect not determined",
    "data.key_policies.malformed": "malformed condition",
    "data.key_policies.selector_gap": "selector or fields not fully reviewed",
    "data.key_policies.unknown": "Unknown",
    "data.key_policies.parse_error": "Policy could not be parsed",
    "data.key_policies.not_found": "Not found during collection",
    "data.key_policies.open_title": "KMS key policies open to any principal",
    "data.key_policies.open_description": (
        "Provisional critical: a saved Allow declaration names any principal for these keys, "
        "without an observed principal restriction or a potentially conflicting Deny for at "
        "least one action: {keys}. This is not a test of effective access."
    ),
    "data.key_policies.external_title": "KMS keys shared with external accounts",
    "data.key_policies.external_description": (
        "Provisional medium: saved policy or grant declarations name accounts with no "
        "verified relationship in this evidence: {keys}. Confirm the relationship and intent "
        "with the client before accepting the finding."
    ),
    "data.key_policies.withheld": "Key policy review withheld by the privacy gate.",
    "data.key_policies.unavailable": "Saved key policy evidence unavailable; coverage is unknown.",
    "data.keys.summary": (
        "Summary: {keys} keys, {aliases} aliases, {dependencies} configured references."
    ),
    "data.keys.counts": (
        "Disabled: {disabled}; pending deletion: {pending}; keys in regions with only defaults: "
        "{empty}; automatic rotation off: {rotation} (provisional medium); references to "
        "disabled or pending-deletion keys: {affected}; external: {external}."
    ),
    "data.keys.filters": (
        "Filters: exact key region (store region for bare unresolved references), key ID, ARN or "
        "alias (resources), and dependency type (resource_type: "
        "s3_bucket, dynamodb_table, sqs_queue, sns_topic, secret)."
    ),
    "data.keys.outside": (
        "Limits: no dependency settings reviewed for RDS, EBS, EFS or AWS Backup; other "
        "uncollected services are not covered."
    ),
    "data.keys.references_limit": (
        "References are saved settings, not actual key use. Default, historical and object-level "
        "keys are not inferred. Bare IDs and aliases are matched in the store's account and region "
        "using the saved aliases; external keys are not inspected."
    ),
    "data.keys.usage_limit": (
        "A region with no non-default resources in the saved regional inventory is a review lead, "
        "not proof the key or region is unused."
    ),
    "data.keys.rotation_limit": (
        "Automatic rotation is assessed only for enabled customer-managed symmetric AWS_KMS keys. "
        "Other keys are not checked; missing or failed reads are unknown. No manual rotation "
        "history is assessed."
    ),
    "data.keys.scope": "Enabled regional coverage: {status}.",
    "data.keys.unresolved_limit": "Limits: {count} local key references could not be resolved.",
    "data.keys.usage_gap": "Limits: saved regional activity is unknown in {count} regions.",
    "data.keys.gaps": "Limits for {key} (region counts): {counts}.",
    "data.keys.details": (
        "Details on pages 2–{total}: keys, aliases, dependencies, regional activity and coverage."
    ),
    "data.keys.not_applicable": (
        "Proposed not applicable: verified key inventory is empty across enabled regions; "
        "see coverage for the saved reads."
    ),
    "data.keys.key": (
        "Key | {region} | {arn} | Alias: {alias} | State: {state} | Manager: {manager} | "
        "Origin: {origin} | Rotation: {rotation} | {usage}"
    ),
    "data.keys.alias": "Alias | {region} | {name} | Target: {target}",
    "data.keys.no_alias": "None saved",
    "data.keys.more_aliases": " (+{count}; see alias rows)",
    "data.keys.no_target": "No saved target",
    "data.keys.dependency": "Dependency | {kind} | {region} | {resource} | {reference} | {result}",
    "data.keys.resolved": "{arn} ({state})",
    "data.keys.external": "External key; state unknown",
    "data.keys.unresolved": "Unresolved key; state unknown",
    "data.keys.usage_row": "Regional activity | {region} | {status}",
    "data.keys.usage_observed": "Resources observed",
    "data.keys.usage_empty": "No non-default resources in saved regional inventory",
    "data.keys.usage_unknown": "Regional activity unknown",
    "data.keys.coverage": "Evidence coverage | {key} | {region} | {status}",
    "data.keys.unknown": "Unknown",
    "data.keys.not_checked": "Not checked",
    "data.keys.on": "Enabled",
    "data.keys.off": "Disabled",
    "data.keys.period": " ({days} days)",
    "data.keys.AWS": "AWS-managed",
    "data.keys.CUSTOMER": "Customer-managed",
    "data.keys.finding_title": "Customer-managed symmetric keys without automatic rotation",
    "data.keys.finding_description": (
        "Saved key metadata and rotation status show that automatic rotation is off for these "
        "enabled keys: {keys}. Severity is provisional pending live validation."
    ),
    "data.keys.withheld": "Key inventory withheld by the privacy gate.",
    "data.keys.unavailable": "Saved key inventory unavailable; coverage is unknown.",
    "data.inventory.by_region": "By region: {counts}",
    "data.inventory.filters": (
        "Filters: region (or unknown for unverified bucket locations), resource_type, resources; "
        "exact matches only."
    ),
    "data.inventory.outside": (
        "Limit: not inventoried here: warehouses (Redshift), search (OpenSearch), caches "
        "(ElastiCache), streams (Kinesis), streaming brokers (MSK), document (DocumentDB) "
        "and graph (Neptune) databases. This does not establish their absence."
    ),
    "data.inventory.pointers": (
        "See 7.3 for keys, 7.6 for secrets and parameters, 7.9 for backups, "
        "and 2.6 and 2.9 for public exposure."
    ),
    "data.inventory.tags": (
        "Limit: classification tags are not available in this inventory. "
        "Name hints are not classifications or findings."
    ),
    "data.inventory.declare": (
        "Ask a 7.1 client question about sensitivity for the exact store type, identifier and "
        "region. Record the client answer with who provided it or the communication it came from. "
        "The logbook records this as an auditor declaration, not collected evidence."
    ),
    "data.inventory.sensitivity_counts": "Declared sensitivity (matching stores): {counts}.",
    "data.inventory.sensitivity_limit": (
        "Only structured, sourced answers count; legacy prose answers do not count. "
        "No declaration does not mean the store is not sensitive."
    ),
    "data.inventory.sensitivity_incomplete": (
        "Limit: some logbook records could not be read; sensitivity declarations may be incomplete."
    ),
    "data.inventory.sensitivity_ref": " (logbook #{seq})",
    "data.sensitivity.label": "Declared sensitivity: {status}",
    "data.sensitivity.yes": "yes",
    "data.sensitivity.no": "no",
    "data.sensitivity.unresolved": "unresolved",
    "data.sensitivity.none": "none",
    "data.inventory.scope": "Enabled regional coverage: {status}.",
    "data.enabled_region_coverage": "Enabled regional coverage: {status}.",
    "data.inventory.scope_detail": "Regional inventory coverage: {status}.",
    "data.no_derived_facts": "Limit: no derived facts declared for this item.",
    "data.encryption.rest.summary": (
        "Summary: {count} stores | encrypted={on}; unencrypted={off}; unknown={unknown}."
    ),
    "data.encryption.transit.summary": (
        "Summary: {count} stores | required={on}; not required={off}; unknown={unknown}."
    ),
    "data.encryption.filters": (
        "Filters: region (including unknown), resource_type (store type code), and resources "
        "(saved identifiers), matched exactly. Coverage and limits are account-wide."
    ),
    "data.encryption.rest.limits": (
        "S3 and DynamoDB always encrypt at rest; an absent setting does not establish a key "
        "or a finding. Configuration describes storage, not historical objects or application "
        "encryption. Review key lifecycle in 7.3 and secrets and parameters in 7.6."
    ),
    "data.encryption.transit.limits": (
        "Limit: only direct S3 bucket policy enforcement and saved, applied PostgreSQL and "
        "MySQL-family RDS parameters are assessed. Partial or conditional denials and missing, "
        "unapplied or conflicting settings do not establish enforcement. A certificate does not "
        "prove TLS is required. No connection tests, alternate access routes or effective "
        "permissions are evaluated. DynamoDB, SQS, SNS, EFS and EBS transit is not assessed."
    ),
    "data.encryption.transit.viewer_limit": (
        "Limit: CloudFront client-to-edge settings are separate from store transport and "
        "do not prove end-to-end encryption or origin-to-store encryption. Redirect-to-HTTPS "
        "allows an initial HTTP request; encrypted means HTTPS delivery, not every request. "
        "Missing viewer policies are not checked, regardless of minimum TLS. Viewer context "
        "uses exact region=global and resources=distribution ID filters; a store resource_type "
        "filter excludes viewer rows. Counts reflect these filters; missing CloudFront evidence "
        "cannot establish that no distributions exist."
    ),
    "data.encryption.transit.viewer_missing": (
        "Limit: CloudFront viewer protocol policy evidence is missing or incomplete; "
        "the client-to-edge leg is not checked."
    ),
    "data.encryption.transit.viewer_summary": (
        "CloudFront client-to-edge context: {count} enabled distributions; "
        "encrypted={encrypted}; HTTP allowed={plaintext}; not checked={unknown}."
    ),
    "data.encryption.transit.viewer_row": (
        "CloudFront distribution {resource} (global): client-to-edge {leg}; "
        "viewer policies (default, then ordered): {policies}."
    ),
    "data.encryption.outside": (
        "Outside the inventory: Redshift, OpenSearch, ElastiCache, Kinesis, MSK, DocumentDB "
        "and Neptune. See 2.6 and 2.9 for public exposure."
    ),
    "data.encryption.rest.provisional": (
        "Only verified unencrypted stores are proposed (high, provisional); disabled regional "
        "EBS defaults are context, not findings."
    ),
    "data.encryption.transit.provisional": (
        "Only verified settings that do not require encrypted connections are proposed "
        "(medium, provisional). This is not proof of reachable plaintext access."
    ),
    "data.encryption.gaps": "Limit: incomplete evidence ({counts}); affected sources: {sources}.",
    "data.encryption.unknown": (
        "Limit: {count} stores have unknown encryption status; {regions} bucket locations are "
        "unknown. Missing, unreadable or conflicting settings do not mean clean."
    ),
    "data.encryption.unknown_keys": (
        "Limit: {count} store settings or regional defaults have an unknown key or key manager."
    ),
    "data.encryption.unknown_certs": (
        "Limit: saved certificate authority or expiry is incomplete for {count} database rows."
    ),
    "data.encryption.not_applicable": (
        "Proposed not applicable: verified account-wide absence of stores reviewed by this item."
    ),
    "data.encryption.no_rows": "No matching stores in the saved evidence.",
    "data.encryption.coverage": "Coverage | {source} | {region} | {status}",
    "data.encryption.row": "Store | {kind} | {region} | {resource} | {state}",
    "data.encryption.default": "EBS regional default | {region} | {state} | {key}",
    "data.encryption.default.on": "enabled",
    "data.encryption.default.off": "disabled",
    "data.encryption.page_start": "Page out of range; numbering starts at 1.",
    "data.encryption.key": "Key: {key} ({manager})",
    "data.encryption.manager.aws": "AWS-managed KMS",
    "data.encryption.manager.owned": "AWS-owned",
    "data.encryption.manager.s3_provider": "provider-managed S3 (saved AES256 setting)",
    "data.encryption.manager.s3_default": "S3 default encryption; no saved key setting",
    "data.encryption.manager.customer": "customer-managed KMS",
    "data.encryption.manager.unknown": "unknown key or manager",
    "data.encryption.certificate": "Certificate authority: {ca}; expiry: {expiry}",
    "data.encryption.rest.on": "encrypted",
    "data.encryption.rest.off": "unencrypted",
    "data.encryption.rest.unknown": "unknown",
    "data.encryption.transit.on": "required",
    "data.encryption.transit.off": "not required",
    "data.encryption.transit.unknown": "unknown",
    "data.encryption.rest.finding_title": "Data stores without encryption at rest",
    "data.encryption.rest.finding_hint": (
        "Provisional high severity: saved settings show unencrypted storage for:"
    ),
    "data.encryption.transit.finding_title": "Data stores not requiring encrypted connections",
    "data.encryption.transit.finding_hint": (
        "Provisional medium severity: saved store settings do not require encrypted connections. "
        "This does not establish that a plaintext client can reach the store:"
    ),
    "data.encryption.withheld": "Encryption evidence withheld by the privacy gate.",
    "data.encryption.unavailable": "Saved encryption evidence unavailable; coverage is unknown.",
    "data.inventory.withheld": "Inventory withheld by the privacy gate.",
    "data.retention.summary": "Retention rows: {count} | By type: {counts} | Regions: {regions}",
    "data.retention.filters": (
        "Filters: region, resource_type (type code), resources (exact identifiers or displayed "
        "log references). Log names masked for privacy can be checked in the cited evidence."
    ),
    "data.retention.limits": (
        "Limits: Ask the client about application-dependent retention and per-item TTL timestamps; "
        "settings do not prove deletion. S3 filters can cover only part of a bucket; current and "
        "noncurrent expiry differ. RDS backup retention and unlinked AWS Backup plans do not "
        "establish primary data expiry. Log delivery destinations and other log systems are not "
        "checked. Log groups and backup plans are status-only; typed sensitivity covers 7.1 stores."
    ),
    "data.retention.no_findings": (
        "No findings proposed from the selected rows; gaps are not clean results."
    ),
    "data.retention.proposals": "Proposed findings: {count} (low, provisional).",
    "data.retention.not_applicable": (
        "Proposed not applicable: verified account-wide absence of reviewed stores and log groups."
    ),
    "data.retention.no_rows": "No saved retention rows match the selection.",
    "data.retention.details": "Complete cited details: pages 2–{total}.",
    "data.retention.withheld": "Retention settings withheld by the privacy gate.",
    "data.retention.unavailable": "Saved retention settings unavailable; retention is unknown.",
    "data.retention.finding_title": "Declared-sensitive store without configured expiry",
    "data.retention.finding_description": (
        "{row}. Ask the client what defines retention and deletion."
    ),
    "data.retention.value.unknown": "Unknown",
    "data.retention.value.application": "Application-dependent; not verified",
    "data.retention.value.days": "{amount} days",
    "data.retention.value.never": "Never expires",
    "data.retention.value.no_lifecycle": "No enabled S3 lifecycle rules",
    "data.retention.value.whole_current": "Current S3 object expiry: whole-bucket rule",
    "data.retention.value.filtered_current": (
        "Current S3 object expiry: filtered rules only in saved evidence"
    ),
    "data.retention.value.current_unknown": "Current S3 object expiry not established",
    "data.retention.value.rule_enabled": "Enabled",
    "data.retention.value.rule_disabled": "Disabled",
    "data.retention.value.whole_bucket": "Whole bucket",
    "data.retention.value.filtered": "Filtered",
    "data.retention.value.expiry_days": "Current objects: {amount} days",
    "data.retention.value.expiry_date": "Current objects: {amount}",
    "data.retention.value.noncurrent_days": "Noncurrent versions: {amount} days",
    "data.retention.value.retain_versions": "Keep {amount} newer noncurrent versions",
    "data.retention.value.delete_marker": "Expired delete-marker cleanup",
    "data.retention.value.ttl_enabled": "TTL enabled; timestamp set per item",
    "data.retention.value.ttl_disabled": "TTL disabled",
    "data.retention.value.ttl_enabling": "TTL enabling",
    "data.retention.value.ttl_disabling": "TTL disabling",
    "data.retention.value.sqs_seconds": "Message retention: {amount} seconds",
    "data.retention.value.sns_days": "FIFO archive retention: {amount} days",
    "data.retention.value.sns_standard": "Standard topic; no FIFO archive",
    "data.retention.value.sns_disabled": "FIFO archive not configured",
    "data.trails.summary": (
        "Trails: {count} | Multi-region: {multi} | Logging: {logging} | Stopped: "
        "{stopped} | Organization (apart): {organization} | Regions: {regions}"
    ),
    "data.trails.exclusions_summary": (
        "Trails: {count} | With management events: {management} | Excluded management "
        "sources: {excluded} | Data event families: {families}"
    ),
    "data.trails.statement": (
        "Configuration only: delivery errors are not saved, so a failing trail is not "
        "detected here. No log events were read."
    ),
    "data.trails.exclusions_statement": (
        "Configuration only: not verified with data. This page shows saved trail "
        "selectors, not recorded events."
    ),
    "data.trails.filters": (
        "Filters: region (exact home region) and resources (exact trail name). Bucket "
        "names are never shown: a bucket is only classed."
    ),
    "data.trails.classes": (
        "Destination classes: own bucket (present in the saved bucket inventory) or "
        "outside the inventory (another account or unreadable). No bucket owner is looked "
        "up."
    ),
    "data.trails.limits": (
        "Limits: delivery errors are not saved. Missing, failed or legacy trail evidence "
        "is listed as a limit, never as clean. Event sources and families are as saved at "
        "capture."
    ),
    "data.trails.gap": "Limit: {evidence} in {region} is {status}; trails there are unknown.",
    "data.trails.read_write_unknown": "unknown",
    "data.protection.unreadable": (
        "Trails whose bucket is unreadable: {count}; their protection is unknown, never clean."
    ),
    "data.retention_trails.gap": (
        "Limit: {evidence} in {region} is {status}; the retention it covers is unknown."
    ),
    "data.retention_trails.flow_row": (
        "Flow logs to log group {group} in {region}: retention {value}. Linked to item 7.10."
    ),
    "data.trails.inventory_gap": (
        "Limit: bucket inventory is unreadable; destination classes are unknown."
    ),
    "data.trails.proposals": "Proposed findings: {count} (high, provisional).",
    "data.trails.no_findings": "No proposed findings.",
    "data.trails.incomplete": (
        "No findings proposed: trail evidence is incomplete in at least one region."
    ),
    "data.trails.details": "Complete cited details: pages 2–{total}.",
    "data.trails.apart": "Organization trails (listed apart)",
    "data.trails.no_rows": "No saved trail rows match the selection.",
    "data.trails.withheld": "Trail configuration withheld by the privacy gate.",
    "data.trails.unavailable": "Saved trail configuration unavailable; trails are unknown.",
    "data.trails.filters_unsupported": (
        "Only region and resources filters apply to items 9.1 and 9.2."
    ),
    "data.trails.scope.single": "single region",
    "data.trails.scope.multi": "multi-region",
    "data.trails.scope.organization": "organization",
    "data.trails.scope.unknown": "scope unknown",
    "data.trails.state.logging": "logging",
    "data.trails.state.stopped": "stopped",
    "data.trails.state.unknown": "logging state unknown",
    "data.trails.destination.own": "own bucket",
    "data.trails.destination.outside": "outside the inventory (another account or unreadable)",
    "data.trails.destination.none": "no bucket",
    "data.trails.destination.unknown": "bucket class unknown",
    "data.trails.management.yes": "yes",
    "data.trails.management.no": "no",
    "data.trails.management.unknown": "not recorded",
    "data.trails.row": "trail {name} | {region} | {scope} | {state} | {destination}",
    "data.trails.exclusion_row": (
        "trail {name} | {region} | management: {management} | read/write: {read_write} | "
        "excluded management sources: {excluded} | data families: {families}"
    ),
    "data.trails.none": "none",
    "data.protection.filters_unsupported": (
        "Only region and resources filters apply to items 9.3 and 9.4."
    ),
    "data.protection.summary": (
        "Trails: {count}. Integrity validation off: {disabled}. Trail buckets with deletion "
        "protection: {protected}. Trail buckets without deletion protection: {unprotected}."
    ),
    "data.protection.statement": (
        "Integrity validation and KMS encryption are the saved trail settings. Deletion "
        "protection is Object Lock or MFA delete on the trail bucket; versioning alone does not "
        "stop deletion. An absent MFA delete setting is read as never enabled. Log contents are "
        "never read."
    ),
    "data.protection.classes": (
        "A trail bucket outside the inventory is not read: its protection is unknown, never clean."
    ),
    "data.protection.filters": "Filters: exact home region or exact trail name.",
    "data.protection.limits": (
        "Limits: integrity, encryption and bucket protection are saved configuration, not verified "
        "with log data. Missing, failed and legacy evidence are shown below."
    ),
    "data.protection.proposals": "Proposed findings: {count} (medium, provisional).",
    "data.protection.no_findings": "No proposed findings.",
    "data.protection.no_rows": "No saved trail rows match the selection.",
    "data.protection.row": (
        "trail {name} | {region} | {destination} | integrity validation: {integrity} | "
        "encryption: {encryption} | versioning: {versioning} | MFA delete: {mfa} | "
        "Object Lock: {lock} | deletion protection: {deletion}"
    ),
    "data.protection.value.integrity.enabled": "on",
    "data.protection.value.integrity.disabled": "off",
    "data.protection.value.integrity.unknown": "unknown",
    "data.protection.value.encryption.kms_in_account": "KMS key in this account",
    "data.protection.value.encryption.kms_other": "KMS key outside this account",
    "data.protection.value.encryption.no_kms": "no KMS key",
    "data.protection.value.encryption.unknown": "unknown",
    "data.protection.value.versioning.enabled": "enabled",
    "data.protection.value.versioning.suspended": "suspended",
    "data.protection.value.versioning.not_reported": "never enabled",
    "data.protection.value.versioning.unknown": "unknown",
    "data.protection.value.versioning.not_applicable": "not applicable",
    "data.protection.value.mfa_delete.enabled": "enabled",
    "data.protection.value.mfa_delete.not_enabled": "not enabled",
    "data.protection.value.mfa_delete.unknown": "unknown",
    "data.protection.value.mfa_delete.not_applicable": "not applicable",
    "data.protection.value.object_lock.enabled": "enabled",
    "data.protection.value.object_lock.disabled": "disabled",
    "data.protection.value.object_lock.unknown": "unknown",
    "data.protection.value.object_lock.not_applicable": "not applicable",
    "data.protection.value.deletion.protected": "protected",
    "data.protection.value.deletion.unprotected": "not protected",
    "data.protection.value.deletion.unknown": "unknown",
    "data.protection.value.deletion.not_applicable": "not applicable",
    "data.protection.finding.title": (
        "Trail bucket without integrity validation or deletion protection"
    ),
    "data.protection.finding.description": (
        "{row}. Ask the client whether anyone could alter or delete these logs unnoticed and who "
        "reviews changes to the trail store."
    ),
    "data.retention_trails.summary": (
        "Trails: {count}. Destinations read: trail buckets {buckets}, log groups {groups}."
    ),
    "data.retention_trails.statement": (
        "Retention is saved configuration: a bucket shows its whole-bucket lifecycle expiry and "
        "a log group its retention. Actual object and event lifetimes are not checked."
    ),
    "data.retention_trails.flow_logs": (
        "Flow logs saved: {count} ({types}). Only a destination that is a log group of this "
        "account is linked, to its 7.10 retention (see details); other flow logs are not linked: "
        "a declared limit, never clean."
    ),
    "data.retention_trails.limits": (
        "Limits: a destination whose retention is unknown is never proposed. A destination outside "
        "the inventory is classed, never read or named."
    ),
    "data.retention_trails.filters": "Filters: exact home region or exact trail name.",
    "data.retention_trails.proposals": "Proposed findings: {count} (low, provisional).",
    "data.retention_trails.no_findings": "No proposed findings.",
    "data.retention_trails.no_rows": "No saved trail rows match the selection.",
    "data.retention_trails.row": "trail {name} | {region} | {destinations}",
    "data.retention_trails.destination": "{kind}: {value}",
    "data.retention_trails.kind.bucket": "trail bucket",
    "data.retention_trails.kind.log_group": "CloudWatch log group",
    "data.retention_trails.kind.outside": "outside the inventory",
    "data.retention_trails.kind.unknown": "destination unknown",
    "data.retention_trails.days": "{amount} days",
    "data.retention_trails.never": "no expiry",
    "data.retention_trails.unknown": "retention unknown",
    "data.retention_trails.only": "only destination",
    "data.retention_trails.recorded": "already proposed in 7.10",
    "data.retention_trails.finding.title": "Trail destination keeps logs under 90 days",
    "data.retention_trails.finding.description": (
        "{row}. Ask the client whether a longer copy exists elsewhere and what remains after "
        "expiry."
    ),
    "data.trails.finding.trail_no_all_region.title": "No multi-region trail",
    "data.trails.finding.trail_no_all_region.description": (
        "No trail covers all regions in the saved evidence. Ask the client which trail "
        "records account activity everywhere."
    ),
    "data.trails.finding.trail_stopped.title": "Multi-region trail stopped",
    "data.trails.finding.trail_stopped.description": (
        "{row}. Ask the client whether the stop is intended and who would notice it."
    ),
    "data.retention.value.rds_days": (
        "Automated backup retention: {amount} days (not database data expiry)"
    ),
    "data.retention.value.backup_plan": "Backup plan; see rule and copy retention below",
    "data.retention.value.backup_after_copy": "Delete after copy",
    "data.retention.rule.lifecycle_rule": "Lifecycle rule {index}",
    "data.retention.rule.backup_rule": "Backup rule {index}",
    "data.retention.rule.backup_copy": "Backup copy {index}",
    "data.macie.summary": (
        "Summary: {rows} rows | Macie by region: enabled={enabled}, paused={paused}, "
        "not enabled={off}, unknown={unknown} | Classification jobs: {jobs}"
    ),
    "data.macie.filters": (
        "Filters: exact region, resource_type (session or classification_job) and/or resources "
        "(exact job IDs). Filters affect rows only; the summary and limits describe the account."
    ),
    "data.macie.limits": (
        "Limits: only service status and job metadata (ID, type, status, creation date, "
        "last-run error flag) are read. Never read or saved: object contents, object keys, "
        "samples, finding bodies, job names, job scopes and bucket lists. Automated discovery, "
        "delegated administrators and member accounts are not read, so an enabled service with "
        "no jobs may still scan data. A job row shows that a job exists, not what it covered."
    ),
    "data.macie.no_findings": (
        "This item proposes no findings. A missing, unreadable or legacy source is a limit, "
        "never proof that discovery is absent or complete."
    ),
    "data.macie.no_rows": "No saved discovery rows match the selection.",
    "data.macie.details": "Complete cited details: pages 2–{total}.",
    "data.macie.withheld": "Discovery evidence withheld by the privacy gate.",
    "data.macie.unavailable": (
        "Saved discovery evidence unavailable; discovery coverage is unknown."
    ),
    "data.macie.label.session": "Session",
    "data.macie.label.job": "Job",
    "data.macie.state.enabled": "Enabled",
    "data.macie.state.paused": "Paused",
    "data.macie.state.not_enabled": "Not enabled",
    "data.macie.state.unknown": "Unknown",
    "data.macie.job": "{id} | {type} | {status} | created {created} | last run error: {error}",
    "data.macie.yes": "yes",
    "data.macie.no": "no",
    "data.macie.status.not_enabled": "Service not enabled; not read",
    "data.misplaced.summary": (
        "Summary: credential markers={markers} | Macie findings={findings} | "
        "Macie counts read in {used} of {total} regions"
    ),
    "data.misplaced.filters": (
        "Filters: exact region, resource_type (marker_group, macie_type, macie_severity or "
        "macie_bucket) and/or resources (exact source code, finding type, severity or bucket "
        "name). Filters affect rows only; the summary and limits describe the account."
    ),
    "data.misplaced.detector": (
        "Credential markers come from the 7.7 detector. Only source, kind and count are shown "
        "here, never a value; read 7.7 for locations, lengths and decisions."
    ),
    "data.misplaced.privacy": (
        "Never read or saved: object keys, samples, finding bodies and object contents. Bucket "
        "names are shown only as aggregate counts."
    ),
    "data.misplaced.limits": (
        "Macie limits: counts of unarchived findings are separate aggregates by type, severity "
        "and bucket name, not cross-tabulated. The API has no continuation, so the bucket list "
        "may be incomplete. Only objects in the scope of classification jobs or automated "
        "discovery are inspected."
    ),
    "data.misplaced.gap": (
        "Macie counts unavailable in {count} of {total} regions (not enabled, unread or "
        "invalid); there only the detector is used."
    ),
    "data.misplaced.inconsistent": (
        "Counts by type and by severity differ in {count} regions (findings changed during the "
        "read); treat those counts as approximate."
    ),
    "data.misplaced.no_findings": (
        "This item proposes no findings; credential markers become findings only in 7.7. Zero "
        "markers or zero Macie findings does not establish that data is correctly placed."
    ),
    "data.misplaced.no_rows": "No saved out-of-place rows match the selection.",
    "data.misplaced.details": "Complete cited details: pages 2–{total}.",
    "data.misplaced.withheld": "Out-of-place evidence withheld by the privacy gate.",
    "data.misplaced.unavailable": "Saved evidence unavailable; out-of-place data is unknown.",
    "data.misplaced.label.marker_group": "Marker group",
    "data.misplaced.label.macie_type": "Macie type",
    "data.misplaced.label.macie_severity": "Macie severity",
    "data.misplaced.label.macie_bucket": "Macie bucket",
    "data.misplaced.count": "count={count}",
    "data.misplaced.severity.Low": "Low",
    "data.misplaced.severity.Medium": "Medium",
    "data.misplaced.severity.High": "High",
    "data.recovery.summary": "Recovery rows: {count}",
    "data.recovery.by_type": "By store type: {counts}",
    "data.recovery.by_region": "By region: {counts}",
    "data.recovery.declared": (
        "Declared sensitive (matching stores): {counts}. Only a sourced, typed yes in the "
        "logbook scopes proposals; prose answers do not count."
    ),
    "data.recovery.filters": (
        "Filters: exact region (including unknown), saved identifier and/or store type code."
    ),
    "data.recovery.limits": (
        "Limits: missing, failed, old or partial evidence is unknown, never clean. AWS Backup "
        "lists previously backed-up resources in the store's region; listing or omission does "
        "not prove ongoing protection or rule out other recovery paths. Plan assignments, "
        "copies in other regions/accounts, standalone snapshots (including EBS/DLM), S3 "
        "per-object retention holds and restore tests are not verified. S3 deletion protection "
        "reports Object Lock configuration, not protection of every object. RDS backup retention "
        "indicates configured PITR, not an available restore point. DynamoDB continuous backup "
        "status is separate from the PITR setting. Queue/topic retention is in 7.10; only "
        "inventoried store types are covered (see 7.1). A dash marks an inapplicable control."
    ),
    "data.recovery.gaps": "Limit: {evidence} | {counts}.",
    "data.recovery.compact_gaps": "Limits by evidence: {evidence}. By status: {counts}.",
    "data.recovery.coverage": "Coverage | {evidence} | {region} | {status}",
    "data.recovery.row": (
        "{kind} | {region} | {resource} | Versioning: {versioning} | Deletion protection: "
        "{deletable} | Backups: {backups} | PITR: {pitr} | Backtrack: {backtrack} | "
        "AWS Backup: {service}"
    ),
    "data.recovery.proposal_summary": (
        "Proposed finding scope: {count} matching declared-sensitive store(s) with an "
        "explicit configuration gap. Medium severity, provisional."
    ),
    "data.recovery.no_rows": "No saved recovery rows match the selection.",
    "data.recovery.no_findings": (
        "No findings proposed from these rows; this is not a clean result."
    ),
    "data.recovery.no_stores": "No saved stores in the current inventory; recovery is unknown.",
    "data.recovery.details": "Detail rows (complete, cited) on pages 2-{total}.",
    "data.recovery.not_applicable": (
        "Not applicable: verified account-wide absence of inventoried stores."
    ),
    "data.recovery.withheld": "Recovery settings withheld by the privacy gate.",
    "data.recovery.unavailable": "Saved recovery settings unavailable; recovery is unknown.",
    "data.recovery.finding_title": (
        "Recovery control gap on a declared-sensitive store (provisional medium)"
    ),
    "data.recovery.status.collected": "Collected",
    "data.recovery.status.collected_empty": "Collected, empty",
    "data.recovery.status.not_collected": "Not collected",
    "data.recovery.status.access_denied": "Access denied",
    "data.recovery.status.error": "Collection error",
    "data.recovery.status.malformed": "Malformed evidence",
    "data.recovery.status.partial": "Partial evidence",
    "data.recovery.status.service_disabled": "Service disabled",
    "data.recovery.status.unverified_source": "Unverified source",
    "data.recovery.status.unknown": "unknown",
    "data.recovery.versioning.enabled": "Enabled",
    "data.recovery.versioning.suspended": "Suspended",
    "data.recovery.versioning.never_configured": "Never configured",
    "data.recovery.versioning.disabled": "Disabled",
    "data.recovery.versioning.not_applicable": "—",
    "data.recovery.versioning.unknown": "Unknown",
    "data.recovery.deletable.protected": "Protected",
    "data.recovery.deletable.unprotected": "Not protected",
    "data.recovery.deletable.not_applicable": "—",
    "data.recovery.deletable.unknown": "Unknown",
    "data.recovery.backups.enabled": "Enabled",
    "data.recovery.backups.disabled": "Disabled",
    "data.recovery.backups.not_configured": "Not configured",
    "data.recovery.backups.not_applicable": "—",
    "data.recovery.backups.unknown": "Unknown",
    "data.recovery.pitr.enabled": "Enabled",
    "data.recovery.pitr.disabled": "Disabled",
    "data.recovery.pitr.not_applicable": "—",
    "data.recovery.pitr.unknown": "Unknown",
    "data.recovery.service.recovery_point_saved": (
        "Listed in AWS Backup with a saved recovery point ARN"
    ),
    "data.recovery.service.not_in_backup": "Not in the saved AWS Backup listing",
    "data.recovery.service.declared_no_recovery_point": (
        "Listed in AWS Backup without a saved recovery point"
    ),
    "data.recovery.service.not_applicable": "—",
    "data.recovery.service.unknown": "Unknown",
    "data.inventory.unavailable": "Saved inventory unavailable; coverage is unknown.",
    "data.inventory.bucket_region": (
        "Limit: bucket region not verified for {count} inventoried buckets; shown as unknown."
    ),
    "data.inventory.bucket_mismatch": (
        "Limit: saved location evidence lists {count} buckets missing from the inventory; "
        "the captures disagree."
    ),
    "data.inventory.coverage": "Inventory coverage | {kind} | {region} | {status}",
    "data.inventory.gaps": "Inventory gaps for {kind} (region counts): {counts}",
    "data.inventory.not_applicable": (
        "Proposed not applicable for 7.1: verified empty inventory for all covered types "
        "across the enabled regions and globally."
    ),
    "data.inventory.row": "Store | {kind} | {region} | {resource}",
    "data.inventory.name_hint": "Name hint: {hints}",
    "data.inventory.details": (
        "Details: pages 2–{total} include all matching rows and the evidence coverage."
    ),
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
        "judgement. API keys are treated as authentication for this count: REST methods "
        "requiring only an API key are excluded, not verified as independently authorized."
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
    "exposure.edge.viewer_leg.encrypted": "encrypted (HTTPS required or HTTP redirected)",
    "exposure.edge.viewer_leg.not_encrypted": "not encrypted (HTTP allowed)",
    "exposure.edge.viewer_leg.not_checked": "not checked (viewer policies missing)",
    "exposure.edge.cloudfront_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Minimum TLS policy: {policy}; "
        "SSL support: {ssl_support}; certificate ARNs: {certificates}."
        "\nClient-to-edge leg: {viewer_leg}; viewer policies (default, then ordered): "
        "{viewer_policies}."
    ),
    "exposure.edge.default_certificate": "default CloudFront certificate (*.cloudfront.net)",
    "exposure.edge.cloudfront_default_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Minimum TLS policy: {policy}; "
        "SSL support: {ssl_support}. Uses the {certificate}. "
        "The minimum protocol cannot be raised without a custom certificate. "
        "\nClient-to-edge leg: {viewer_leg}; viewer policies (default, then ordered): "
        "{viewer_policies}."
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
    "finding.reason": "Reason (optional)",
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
    "closure.kept_open": "Phase kept open: the auditor chose not to close it; nothing was closed.",
    "live.question": "Authorize this AWS command{warning}? [ref {reference}]: {command}",
    "live.warning": " (reads customer content)",
    "live.schema_warning_title": "Output may contain client data",
    "live.schema_warning_description": "Live output may contain client data.",
    "regions.question": "Confirm the inventory's regional scope or edit the list.",
    "regions.proposed": "Proposed regions",
    "regions.reason.resources": "resources: {count}",
    "regions.reason.previous": "previously confirmed",
    **{f"regions.type.{key}": label.plural for key, label in INVENTORY_LABELS.items()},
    "capture.idle": "No capture is in progress.",
    "capture.confirmed_regions": "Confirmed regions: {regions}",
    "capture.retry_may_help": "retry may help",
    "capture.retry_will_not_help": "retry will not help",
    "capture.repeated_cause": "same cause on two attempts; retry will not help",
    "capture.job_missing": "No capture job found for that ID.",
    "capture.snapshots_unavailable": "No readable inventory or full snapshots.",
    "capture.inventory": "Latest inventory snapshot",
    "capture.full": "Latest full snapshot",
    "capture.snapshot": "{label}: {name} | Date: {date} | Regions: {regions} | Gaps: {gaps}",
    "capture.gaps_unknown": "unknown",
    "capture.denied": "access denied: fix permissions, then a retry can recover it",
    "capture.region_total": (
        "{count} enabled regions; progress includes the global inventory collector run."
    ),
    "capture.progress_scope": (
        "Inventory progress counts collector runs; global inventory is an additional "
        "collector run, not an enabled region."
    ),
    "capture.entries_definition": (
        "Evidence entries are distinct collected (key, region) entries in the current "
        "snapshot family, including linked inventory; not files, raw reads or data rows."
    ),
    "capture.retry_scope": (
        "A retry runs all non-collected full-snapshot keys (including access denied), "
        "grouped by collector and region; one collector run may produce multiple evidence "
        "entries. Recovery is not guaranteed."
    ),
    "capture.reference": (
        "Reference full snapshot: {snapshot}; this full snapshot and its sealed retry "
        "complements form the current evidence family. The latest full snapshot remains its parent."
    ),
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
    # Items 9.5 and 9.11 (network and service log sources, centralization).
    "logsrc.family.flow_logs": "Flow logs",
    "logsrc.family.load_balancers": "Load balancers",
    "logsrc.family.cloudfront": "CloudFront distributions",
    "logsrc.family.waf": "WAF web ACLs",
    "logsrc.family.api": "API Gateway stages",
    "logsrc.family.buckets": "Bucket access logs",
    "logsrc.family.functions": "Function logs",
    "logsrc.state.on": "on",
    "logsrc.state.off": "off",
    "logsrc.state.unknown": "unknown",
    "logsrc.state.error": "delivery error",
    "logsrc.state.configured": "configured by default",
    "logsrc.state.not_classic": "no classic log",
    "logsrc.state.no_access": "no access log",
    "logsrc.detail.classic": "classic",
    "logsrc.detail.not_in_read": "not in the logging read",
    "logsrc.detail.default_group": "default group",
    "logsrc.detail.custom_group": "custom group",
    "logsrc.account.own": "this account",
    "logsrc.account.outside": "another account or unreadable",
    "logsrc.account.unflagged": "account not shown (S3)",
    "logsrc.status.not_collected": "not collected",
    "logsrc.status.access_denied": "access denied",
    "logsrc.status.error": "error",
    "logsrc.status.malformed": "malformed",
    "logsrc.status.service_disabled": "service disabled",
    "logsrc.status.unknown": "unknown",
    "central.class.logs": "CloudWatch Logs",
    "central.class.s3": "S3",
    "central.class.firehose": "Firehose",
    "central.class.other": "other service",
    "central.class.unknown": "not saved",
    "logsrc.summary": (
        "Log sources: {count} | On: {on} | Off: {off} | Unknown: {unknown} | "
        "Delivery error: {error} | Configured by default: {configured} | Regions: {regions}"
    ),
    "logsrc.summary.family": (
        "{family}: {count} | on {on} | off {off} | unknown {unknown} | "
        "delivery error {error} | configured {configured}"
    ),
    "logsrc.summary.partial": ("Without classic or access log (not shown as off): {partial}"),
    "logsrc.filters": (
        "Filters: exact region (global sources appear only without a region filter) and "
        "resource_type (flow_logs, load_balancers, cloudfront, waf, api, buckets or functions). "
        "Filters change rows only."
    ),
    "logsrc.filters_only": (
        "Filters: only exact region and, on item 9.5, resource_type are supported."
    ),
    "logsrc.resource_type.invalid": (
        "resource_type must be one of: flow_logs, load_balancers, cloudfront, waf, api, "
        "buckets, functions."
    ),
    "logsrc.limit.unknown_not_off": (
        "Limit: a source whose logging state is not saved is unknown, never off. An absent "
        "CloudFront logging setting, a bucket whose region was not collected and a bucket "
        "missing from the logging read are unknown."
    ),
    "logsrc.limit.flow_resource": (
        "Limit: flow logs name only their resource kind, so VPCs without a flow log cannot be "
        "determined."
    ),
    "logsrc.limit.s3_account": (
        "Limit: bucket access logs are classed by the bucket inventory; other S3 destinations "
        "carry no account flag."
    ),
    "logsrc.limit.waf_scope": (
        "Limit: a web ACL in neither the ACL inventory nor the logging read is not visible."
    ),
    "logsrc.limit.flow_expiry": "Limit: flow log retention is not linked here; see item 9.4.",
    "logsrc.limit.cloudfront_classic": (
        "Limit: CloudFront no classic log covers the classic setting only; v2 and real-time logs "
        "are not read."
    ),
    "logsrc.limit.api_access": (
        "Limit: API Gateway no access log covers stage access logging only; execution logs are "
        "not read."
    ),
    "logsrc.limit.destinations_unsaved": (
        "Limit: destinations of load balancer and CloudFront logs are not saved; they are "
        "shown as not saved."
    ),
    "logsrc.limit.functions": (
        "Limit: function logs are configured by default; delivery depends on the execution "
        "role and is not verified. No log content is read."
    ),
    "logsrc.limit.no_findings": "No findings are proposed for items 9.5 and 9.11.",
    "logsrc.limit.more_rows": (
        "{count} more limit rows are not shown on this page: filter by exact region to see them."
    ),
    "logsrc.limit.more_regions": "and {count} more",
    "logsrc.scope.counts": (
        "Regions: {enabled} enabled, {inside} inside the confirmed snapshot scope."
    ),
    "logsrc.scope.out_of_scope": (
        "Limit: {count} enabled regions are outside the confirmed snapshot scope and were not "
        "read: {regions}. Their coverage is not read."
    ),
    "phase9.overview": (
        "Phase 9 page 1: items 9.1 to 9.9, 9.11 and 9.12 have item pages. Item 9.2 is "
        "configuration only and not verified with data: it shows saved selectors, not recorded "
        "events. Item 9.10 (attack path detectability) is pending phase 8: it has no evidence "
        "here and is not read as detectable. The plan marks it mandatory, but it does not "
        "prevent closure of phase 9 while phase 8 is open."
    ),
    "phase9.script.conditional_required": "required once phase 8 is closed",
    "phase9.pending.item": (
        "Item 9.10 is pending phase 8. No saved evidence or finding covers it; its absence is "
        "not a sign that attack paths would be detected."
    ),
    "phase9.overview.closed": (
        "Item 9.10 now reviews confirmed phase 8 paths against saved trails and alarm chains. "
        "It is required after phase 8 closes; no confirmed paths means it does not apply."
    ),
    "attack.detect.summary": (
        "Current paths: {considered}; excluded: {excluded}; stale: {stale}; "
        "truncated candidates: {truncated}; exhausted searches: {exhausted}."
    ),
    "attack.detect.filters": (
        "Filters: exact region and/or path ID in resources; other filters are unsupported."
    ),
    "attack.detect.limits": (
        "Limits: only saved link actions and regions are considered. Logging and notification "
        "are configuration possibilities, not observed events. Data-event resource selectors, "
        "delivery, unknown actions, failed collection and truncated phase 8 candidates remain "
        "unknown. No finding, severity or confirmation is automatic."
    ),
    "attack.detect.none": "Does not apply: phase 8 closed with no confirmed paths.",
    "attack.detect.no_current": "No current paths. Excluded and stale paths are not detectable.",
    "attack.detect.path": "Confirmed path {path}: {links} links.",
    "attack.detect.link": (
        "Link {number} ({kind}, {source} -> {target}): {action} in {region}; "
        "logged: {logged}; notification: {notification}."
    ),
    "attack.detect.potential": "possible from saved configuration (not verified with events)",
    "attack.detect.unknown": "unknown",
    "attack.detect.no_action": "no saved API action",
    "attack.detect.pages": "Detail pages: 2–{count}.",
    "logsrc.limit.centralization_optional": (
        "Centralization is optional: shown from destination classes and never a finding. "
        "Destination names and foreign account identifiers are never shown."
    ),
    "logsrc.limit.gap": "Limit: {key} in {regions} is {status}; sources there are unknown.",
    "logsrc.central.summary": (
        "Destinations: this account {own} | another account {outside} | account not shown "
        "(S3) {unflagged} | not saved {unknown}"
    ),
    "logsrc.central.by_class": (
        "By class: CloudWatch Logs {logs} | S3 {s3} | Firehose {firehose} | other {other}"
    ),
    "logsrc.central.trails": (
        "Trail destinations: this account {own} | another account {outside} | "
        "no bucket {none} | unknown {unknown}"
    ),
    "logsrc.row.destination": "Destination | {service} | {account}",
    "logsrc.row.no_destination": "Destination: none saved",
    "logsrc.row.unknown_destination": "Destination: not saved",
    "logsrc.row.trail": "Trail | {region} | {name} | {destination}",
    "logsrc.row.source": "{family} | {region} | {identity} | {state}{detail}",
    "logsrc.none": "No saved rows match the selection.",
    "logsrc.withheld": "Log source evidence withheld by the privacy gate.",
    "logsrc.unavailable": "Log source evidence could not be read.",
    "attack.objective": (
        "Determine whether saved evidence forms end-to-end attack paths to serious objectives, "
        "or explain why starts and objectives do not connect."
    ),
    "attack.milestone": (
        "Review candidates link by link, record exclusions and what breaks each confirmed path; "
        "minimum cut is a lead, not an automatic fix."
    ),
    "attack.assumed_compromise": "assumed compromise (hypothetical private workload)",
    "attack.network_only_limit": (
        "Network interface observed; reach to an objective not established. "
        "Excluded pending a path calculation."
    ),
    "attack.script.8.1.title": "Starting points",
    "attack.script.8.1.question": "Which positions can realistically start a path?",
    "attack.script.8.1.why": "A path matters only if someone can start it.",
    "attack.script.8.1.background": (
        "Read phase_facts 8.1 page 1, then cited detail pages. "
        "External accounts are shown by alias, not raw account ID."
    ),
    "attack.script.8.2.title": "Objectives",
    "attack.script.8.2.question": (
        "Which sensitive stores, administrative signals and controls matter?"
    ),
    "attack.script.8.2.why": "Objectives distinguish impacts.",
    "attack.script.8.2.background": "Read phase_facts 8.2 page 1, then cited detail pages.",
    "attack.script.8.3.title": "From the internet to data",
    "attack.script.8.3.question": "Can a public entry reach declared sensitive data?",
    "attack.script.8.3.why": "External access to sensitive data deserves attention.",
    "attack.script.8.3.background": "Read phase_facts 8.3 page 1 and cited details.",
    "attack.internet.summary": (
        "Considered starts: {starts}; objectives: {objectives}; excluded: {excluded}; "
        "candidates: {paths}. Detail pages: 2-{pages}."
    ),
    "attack.internet.limits": (
        "Limits: saved evidence only; no AWS call or execution. 6 links; per-pair cap 3; "
        "truncated: {truncated}; budget exhausted: {exhausted}. EC2 roles only; "
        "S3, DynamoDB and RDS cluster data-API reads only. IAM signals are not "
        "effective access; public ports do not prove execution. No automatic confirmation "
        "or severity; missing coverage is not clean."
    ),
    "attack.internet.filters": (
        "Filters: exact region, public_entry resource_type and entry resources; "
        "identity matches no public entry."
    ),
    "attack.internet.considered": "Considered",
    "attack.internet.excluded": "Excluded",
    "attack.internet.boundary": "not an effective public entry; boundary breaks path",
    "attack.internet.no_role": "no observed role binding; missing identity link",
    "attack.internet.role_signal": "public reach does not establish role acquisition",
    "attack.internet.unsafe": "identifier cannot safely represent a link",
    "attack.internet.undeclared": "no affirmative sourced sensitivity declaration",
    "attack.internet.not_modelled": "access link not modelled for this store type",
    "attack.internet.none": "none",
    "attack.internet.gap": "missing or unreadable evidence; no clean verdict",
    "attack.internet.no_path": "No path",
    "attack.internet.basis": (
        "basis: {starts} public starts and {objectives} declared objectives considered; "
        "no continuous evidenced chain"
    ),
    "attack.internet.not_confirmable": "deduced; not confirmable",
    "attack.internet.candidates": "Candidates are hypotheses, not confirmed paths.",
    "attack.script.8.4.title": "From a limited identity to administrator",
    "attack.script.8.4.question": "Can a limited identity reach account administration?",
    "attack.script.8.4.why": "One compromised user may control the account.",
    "attack.script.8.4.background": (
        "Read phase_facts 8.4 page 1 and cited detail pages; deduced links are not confirmable."
    ),
    "attack.script.8.7.title": "Erasure of traces and persistence",
    "attack.script.8.7.question": "Can a path erase traces or preserve access?",
    "attack.script.8.7.why": "Control changes can hide activity or preserve access.",
    "attack.script.8.7.background": (
        "Read phase_facts 8.7 page 1 and cited detail pages; deduced links cannot be confirmed."
    ),
    "attack.script.8.8.title": "Validation of each path",
    "attack.script.8.8.question": "Which candidate links are verified and what breaks the path?",
    "attack.script.8.8.why": "An unvalidated path is a hypothesis, never a confirmed finding.",
    "attack.script.8.8.background": (
        "Read phase_facts 8.8 page 1 and every cited detail page. Compare current evidence "
        "with each saved fingerprint; stale conclusions need revalidation. Manual links require "
        "existing evidence. Only the auditor confirms, discards or sets severity."
    ),
    "attack.script.8.9.title": "Minimum cut and priority",
    "attack.script.8.9.question": "Which fix breaks the most confirmed paths?",
    "attack.script.8.9.why": "Shared links guide the auditor's remediation order.",
    "attack.script.8.9.background": (
        "Read phase_facts 8.9 page 1 and cited details. Only current auditor-confirmed "
        "all-verified paths count. Greedy cut is a lead, not a cost estimate. "
        "The auditor decides severity and priority. Nothing is executed."
    ),
    "attack.cut.summary": (
        "Confirmed paths: {confirmed}; excluded: {excluded}; truncated candidates: {truncated}."
    ),
    "attack.cut.limits": (
        "Limits: six links, three per pair; bounded search; missing coverage "
        "is not clean. No effort estimate; greedy cut is a lead only."
    ),
    "attack.cut.filters": (
        "Exact filters: region (link), resource_type (manual/generated), "
        "resources (path id), identity (start)."
    ),
    "attack.cut.per_path": "Minimum path cut (one link)",
    "attack.cut.priority": "Priority lead",
    "attack.cut.breaks": "breaks {count} paths",
    "attack.validation.summary": (
        "Considered: {considered}; excluded by filters: {excluded}; truncated: {truncated}."
    ),
    "attack.validation.limits": (
        "At most 6 links and 3 candidates per start-objective pair; bounded search may "
        "omit paths. Missing evidence is a limit, not a clean verdict; no path is executed."
    ),
    "attack.validation.filters": (
        "Filter by exact link region, objective kind (manual for manual chains), "
        "path id or start identity."
    ),
    "attack.validation.state": "Judgement",
    "attack.validation.confirmable": "All links verified",
    "attack.validation.considered": "considered",
    "attack.validation.confirmed": "confirmed",
    "attack.validation.discarded": "discarded",
    "attack.validation.to_revalidate": "to revalidate",
    "attack.validation.not_confirmable": "not confirmable",
    "attack.validation.legacy": "legacy, unvalidated, never confirmable",
    "attack.erasure.considered": "Considered",
    "attack.erasure.excluded": "Excluded",
    "attack.erasure.deduced": "deduced; not confirmable",
    "attack.erasure.gap": (
        "no scoped Allow, explicit Deny, unreadable grant or unresolved boundary; "
        "no established link"
    ),
    "attack.erasure.empty": "No saved control-change link; this is not a clean verdict.",
    "attack.erasure.summary": (
        "Considered: {considered}; excluded: {excluded}; truncated candidates: {truncated}. "
        "Detail pages follow."
    ),
    "attack.erasure.limits": (
        "Limits: 6 links; cap 3 per start-objective pair. Saved 5.9 identity grants only; "
        "target controls, SCPs, session policies, resource policies and conditions are not fully "
        "evaluated. Network-rule changes indicate possible persistence, not durable access. "
        "No AWS calls, executed path, automatic severity or confirmation."
    ),
    "attack.erasure.filters": (
        "Filters: exact global region, objective kind (resource_type), objective or identity "
        "identifier (resources), identity ARN."
    ),
    "attack.account_admin": "account administration",
    "attack.third_party.considered": "Considered",
    "attack.third_party.excluded": "Excluded",
    "attack.third_party.not_sensitive": "No declared sensitive objective; no path",
    "attack.third_party.unsupported": "Access link not modelled for this store or identifier",
    "attack.third_party.trust_limit": "No permitted trust to an administrator role; no path",
    "attack.third_party.gap": "Missing saved coverage; not a clean verdict",
    "attack.third_party.no_path": (
        "No path: {starts} external starts and {objectives} objectives considered; "
        "no supported link connects them"
    ),
    "attack.third_party.summary": (
        "External starts considered: {starts}; objectives: {objectives}; "
        "excluded: {excluded}; candidate paths: {paths}; truncated: {truncated}"
    ),
    "attack.third_party.limits": (
        "Limit: up to 6 links, 3 paths per start-objective pair; "
        "expansion exhausted: {exhausted}. IAM, conditions, SCPs, boundaries and "
        "effective resource access not fully evaluated; deduced links never confirmable; "
        "no automatic severity or confirmation."
    ),
    "attack.third_party.filters": (
        "Exact filters: region, resource_type=external_account, resources=account IDs, "
        "identity=account ID."
    ),
    "attack.script.8.6.title": "From a third party or another account",
    "attack.script.8.6.question": "Can external accounts reach sensitive objectives?",
    "attack.script.8.6.why": "External access does not depend on the client's security.",
    "attack.script.8.6.background": (
        "Read phase_facts 8.6 page 1 and cited details; external accounts are shown "
        "by alias, not raw account ID; deduced links are not confirmable."
    ),
    "attack.identity_admin.considered": "Considered",
    "attack.identity_admin.excluded": "Excluded",
    "attack.identity_admin.deduced": "deduced; not confirmable",
    "attack.identity_admin.unconfirmed": "administration not fully evaluated",
    "attack.identity_admin.broken": "explicit Deny breaks the link or no scoped Allow",
    "attack.identity_admin.boundary": "permissions boundary blocks the action",
    "attack.identity_admin.unknown": (
        "unreadable policy or unresolved condition; no established link"
    ),
    "attack.identity_admin.no_rows": "No matching saved identity signals; no clean verdict.",
    "attack.identity_admin.summary": (
        "Considered: {considered}; excluded: {excluded}; truncated candidates: {truncated}. "
        "Detail pages follow."
    ),
    "attack.identity_admin.limits": (
        "Limits: 6 links; cap 3 per start-objective pair; only saved identity grants and "
        "explicit Denies evaluated. Boundaries, SCPs, session policies, resource policies "
        "and conditions are not fully evaluated. No AWS calls, executed path, automatic "
        "severity or confirmation."
    ),
    "attack.identity_admin.filters": (
        "Filters: exact global region, identity kind, identity ARN or resources ARN."
    ),
    "attack.script.8.5.title": "From a compromised component",
    "attack.script.8.5.question": "Could a compromised component reach an objective?",
    "attack.script.8.5.why": "Containment limits the impact of a component failure.",
    "attack.script.8.5.background": (
        "Read phase_facts 8.5 page 1, then cited detail pages. Both public exposure "
        "and hypothetical assumed compromise are considered; no route is executed."
    ),
    "attack.component.summary": (
        "Candidates: {candidates}; considered starts: {starts}; objectives: {objectives}; "
        "excluded: {excluded}; truncated: {truncated}; detail pages: 2-{pages}."
    ),
    "attack.component.limits": (
        "Limits: saved evidence only, no AWS calls or executed routes. Network reach is "
        "calculated, not tested. Administrative permission is not fully evaluated. "
        "Only administrator roles and declared sensitive stores are objectives here; "
        "security-control changes belong to 8.7. "
        "Unknown links and missing coverage are not containment. Maximum 6 links; "
        "3 candidates per start-objective pair; expansion budget exhausted: {exhausted}. "
        "No automatic confirmation or severity; auditor judgement required."
    ),
    "attack.component.coverage": (
        "Evidence gaps: administrative {admin}; workload inventories {workloads}; "
        "network calculations unresolved {network}; store coverage/routes {stores}; "
        "conditioned store-read signals excluded {guarded}. "
        "These limits do not establish that no path exists."
    ),
    "attack.component.filters": (
        "Exact filters: region, start kind (resource_type), identifier (resources), "
        "attached role (identity)."
    ),
    "attack.component.considered": "Considered",
    "attack.component.role_observed": "resolved attached role",
    "attack.component.network_observed": (
        "saved network interface; reach still calculated separately"
    ),
    "attack.component.no_path": (
        "No path from considered starts to saved objectives. "
        "Missing role, grant or network link does not prove containment."
    ),
    "attack.component.no_role": "No verified attached role or applicable network link",
    "attack.component.excluded": "Excluded",
    "attack.component.undeclared": "no affirmative sourced sensitivity declaration",
    "attack.limits": (
        "Only saved facts from phases 2–7 and existing calculation tools; no AWS call, account "
        "action or executed path. Review considered starts, objectives, exclusions and evidence "
        "gaps in each item page 1. Search: up to 6 links, cap 3 per start-objective pair; "
        "each page 1 reports its own truncated candidates and limits. A deduced link is not "
        "confirmable; the auditor alone confirms, discards and assigns severity. Paths cover "
        "only this account, not an operating system, application or another account. Path "
        "tracing and permissions evaluation limits apply; likelihood is not estimated. "
        "Optional 8.10 and 8.11 are outside delivery. After phase 8 closes, 9.10 is required "
        "for confirmed paths (not applicable if none)."
    ),
    "attack.summary": "Considered: {considered}; excluded: {excluded}. Detail pages: 2-{pages}.",
    "attack.plan_limits": (
        "Limits: saved facts only; no AWS call, no path executed. Missing coverage is a limit, "
        "never a clean verdict. Search limit: 6 links; per-pair cap: 3; truncated "
        "candidates: 0 (inventory only; search not run). No automatic confirmation or severity."
    ),
    "attack.admin_limit": (
        "Administration not fully evaluated: session policies, resource policies, RCPs and "
        "some conditions are not modeled. An objective's classification does not change "
        "any path link's verified/deduced status."
    ),
    "attack.filters": (
        "Filters: exact region, kind (resource_type), saved identifier (resources), identity."
    ),
    "attack.admin_state": "administration not fully evaluated",
    "attack.broad_state": "broad policy signal",
    "attack.privilege_state": "privilege-change permission signal; effective access unconfirmed",
    "attack.enabled": "enabled",
    "attack.disabled": "not enabled",
    "attack.considered": "Considered",
    "attack.excluded": "Excluded",
    "attack.undeclared": "no affirmative sourced sensitivity declaration",
    "attack.no_signal": "no administrative-permission signal",
    "attack.missing": "evidence missing or unreadable; cannot classify",
    "attack.no_rows": "No saved entries match the selection; this does not establish absence.",
}

_ES = {
    "region_scope.script.question": "¿Qué regiones de AWS confirma el auditor en el alcance?",
    "region_scope.script.why": (
        "Las regiones confirmadas delimitan la auditoría. Los recursos en una región no "
        "declarada pueden indicar un alcance mal definido o actividad sin controlar."
    ),
    "region_scope.script.background": (
        "Use la decisión de alcance registrada por el auditor o pídale que confirme las regiones "
        "si no consta. El inventario solo señala recursos observados fuera de alcance, por "
        "región, como pregunta separada o posible hallazgo; no bloquea este punto. Revise los "
        "tipos de recursos fuera de alcance solo si el auditor lo solicita."
    ),
    "region_scope.confirm": (
        "No consta una decisión del auditor sobre el alcance regional. Pídale que confirme "
        "qué regiones están en alcance. No proponga una limitación por falta de evidencia "
        "fuera de alcance."
    ),
    "region_scope.conclusion": "El auditor confirmó estas regiones en alcance: {regions}.",
    "region_scope.reason": "Decisión del auditor sobre el alcance regional {decision}",
    "region_scope.propose": (
        "Proponga el punto 1.3 como revisado mediante review_item_propose, con base "
        "auditor_declaration y motivo: {reason}. No cite el inventario como base. Pida al "
        "auditor solo que acepte la propuesta, no que vuelva a confirmar las regiones."
    ),
    "review.reason.region scope must use the auditor declaration basis": (
        "el alcance regional debe tratarse como declaración del auditor"
    ),
    "region_scope.outside": "{region}: {count} recursos no predeterminados fuera de alcance.",
    "region_scope.question": (
        "Posible hallazgo en 1.3: ¿se esperaba la actividad fuera de las regiones confirmadas? "
        "Plantéelo por separado; no bloquea la confirmación de las regiones."
    ),
    "review.reason.auditor declaration proposal requires a scope decision reason": (
        "indique en el motivo el ID del registro de la decisión de alcance regional del auditor"
    ),
    "review.reason.an auditor declaration proposal cannot claim evidence": (
        "una propuesta basada en una declaración del auditor no puede alegar evidencia"
    ),
    "read.long": (
        "Lectura larga: {pages} páginas. Acota la lectura con sus filtros, o pide solo la página "
        "que responde a la pregunta."
    ),
    "facts.names.identity_filter": (
        "Los nombres requieren modo detalle: filtrar por identidad es una petición de detalle. "
        "Use detail=true solo cuando el auditor pida nombres."
    ),
    "facts.names.identity_unsupported": (
        "Los filtros por identidad no se admiten en los hechos de la fase 4; "
        "lea la salida de detalle."
    ),
    "facts.names.requested": (
        "Nombres incluidos: se pidió el modo detalle para este hecho de fase."
    ),
    "facts.names.withheld": (
        "Nombres omitidos: esta respuesta solo da clases, recuentos y regiones. Use detail=true "
        "solo cuando el auditor pida nombres."
    ),
    "review.closed": "Reabra la fase antes de revisarla.",
    "review.procedure": (
        "Revisión automática de {phase}. Pending items: {items}\n"
        "Use solo evidencia capturada; nunca llame a AWS. "
        "Omita los puntos tratados por el auditor. "
        "Guarde cada tratamiento inmediatamente mediante review_item_propose y cite evidencia "
        "del snapshot para conclusiones basadas en evidencia. Para lo que AWS no puede mostrar, "
        "deje una pregunta abierta como limitación, sin inventar respuestas. Excepción: para "
        "el punto 1.3, consulte el alcance regional del auditor mediante phase_facts y no "
        "proponga una limitación de cobertura. Cada tratamiento "
        "es una propuesta del asistente hasta que lo confirme el auditor. No emita un veredicto "
        "de cumplimiento. Escriba en el idioma del proyecto; cite controles normativos solo "
        "por identificador con prefijo y nunca trate la referencia normativa como evidencia "
        "del cliente. No afirme que existe una referencia normativa si no se ha cargado."
    ),
    "review.error": "No se pudo continuar la revisión automática: {reason}",
    "review.confirmation.required": "requiere confirmación del auditor",
    "review.item.stale": "La propuesta cambió; solicite la decisión de nuevo",
    "review.relation.stale": "La relación cambió; solicite la decisión de nuevo",
    "review.relation.outside_focus": (
        "Se rechazó la relación {requirement}, no toda la revisión: sus citas están fuera del "
        "enfoque de revisión. Evidencia fuera del enfoque: {outside}. Enfoque de revisión de "
        "este control: {focus}. Relacione otros puntos, o deje este control sin revisar con "
        "review_annex_record."
    ),
    "review.reason.outside the review focus": "fuera del enfoque de revisión",
    "review.reason.a proposed finding lacks cited collected evidence": (
        "un hallazgo propuesto no cita evidencia recogida; acéptelo con finding_accept"
    ),
    "review.reason.no review run is open for this phase": (
        "no hay ejecución de revisión abierta para esta fase"
    ),
    "review.focus.annex": "Elementos fuera del enfoque de revisión: {ids}",
    "review.focus": (
        "Enfoque de revisión (tipos de evidencia: {evidence}; recursos: {resources}). Las "
        "propuestas de elementos y de hallazgos usan este enfoque; un control con enfoque "
        "propio limita solo sus relaciones a ese enfoque."
    ),
    "framework.reason.evidence_type": "tipo de evidencia de Drystone desconocido",
    "framework.reason.renamed": (
        'campo anterior; cargue la referencia de nuevo con "controls" en lugar de "requirements"'
    ),
    "framework.resource_warning": (
        "Aviso: identificadores de recurso no encontrados en el snapshot completo actual: {ids}."
    ),
    "review.confirmation.declined": "Rechazado por el auditor: no se ejecutó ni aplicó nada.",
    "review.confirmation.cancelled": "Cancelado por el auditor: no se ejecutó ni aplicó nada.",
    "review.confirmation.unauthorized": (
        "No autorizado: la respuesta no incluía la decisión explícita de aceptar, o la referencia "
        "ya no coincide con la acción mostrada; no se ejecutó ni aplicó nada."
    ),
    "review.reason.invalid": "solicitud de revisión inválida",
    "review.reason.full snapshot required": "la fase requiere un snapshot completo legible",
    "review.reason.phase is not in progress": "la fase no está en curso",
    "review.reason.unknown phase item": "punto de fase desconocido",
    "review.reason.item already addressed by the auditor": "punto ya tratado por el auditor",
    "review.reason.item already addressed": "punto ya tratado",
    "review.reason.item already proposed or rejected": "punto ya propuesto o rechazado",
    "review.reason.item already proposed, rejected or questioned": (
        "punto ya propuesto, rechazado o consultado"
    ),
    "review.reason.item requires collected snapshot evidence": (
        "el punto requiere evidencia capturada del snapshot"
    ),
    "review.reason.a limitation or not applicable proposal cannot claim evidence": (
        "una propuesta de limitación o no aplicable no puede alegar evidencia"
    ),
    "review.reason.proposal changed": "la propuesta cambió",
    "review.reason.finding proposal changed": "la propuesta de hallazgo cambió",
    "review.reason.relation changed": "la relación cambió",
    "review.reason.review changed": "la revisión cambió",
    "review.reason.finding requires collected snapshot evidence": (
        "el hallazgo requiere evidencia capturada del snapshot"
    ),
    "review.reason.question and reason are required": "se requieren pregunta y motivo",
    "review.reason.no matching framework reference for this review run": (
        "no hay referencia normativa correspondiente a esta ejecución"
    ),
    "review.reason.pending proposal of an ended review run: the framework reference changed; "
    "reject it now or accept it in a new review run": (
        "propuesta pendiente de una ejecución terminada: la referencia normativa cambió; "
        "recházela ahora o acéptela en una nueva ejecución de revisión"
    ),
    "review.reason.framework reference changed during review": (
        "la referencia normativa cambió durante la revisión"
    ),
    "review.reason.run annex already recorded": "el anexo de esta ejecución ya está registrado",
    "review.reason.annex already recorded for this run": (
        "el anexo ya está registrado para esta ejecución (código: already_recorded)"
    ),
    "review.reason.annex must list each unreviewed framework control id exactly once": (
        "el anexo debe listar cada identificador de control normativo no revisado una sola vez"
    ),
    "review.reason.unknown framework control id in loaded reference": (
        "identificador de control normativo desconocido en la referencia cargada (código: unknown)"
    ),
    "review.reason.explanation is required": "se requiere una explicación",
    "review.reason.framework control already proposed in this run": (
        "el control normativo ya fue propuesto en esta ejecución"
    ),
    "review.reason.relation needs valid phase item or finding ids": (
        "la relación requiere identificadores válidos de puntos o hallazgos de la fase"
    ),
    "review.reason.finding must be proposed or accepted in this phase": (
        "el hallazgo debe estar propuesto o aceptado en esta fase"
    ),
    "review.reason.contradicted relation requires a proposed or accepted finding": (
        "la relación contradicha requiere un hallazgo propuesto o aceptado "
        "(código: finding_required)"
    ),
    "review.reason.supported relation requires cited collected AWS evidence": (
        "la relación respaldada requiere evidencia de AWS capturada y citada"
    ),
    "review.saved": "Propuesta del asistente guardada para {item}: {proposal}",
    "review.missing": "La propuesta ya no está pendiente; solicite la revisión de nuevo.",
    "review.accept": "aceptar",
    "review.reject": "rechazar",
    "review.confirm": (
        "¿Confirma {action} la propuesta del asistente para {item}? Base: {basis}. {detail}\n"
        "Referencia: {reference}"
    ),
    "review.accepted": "El auditor confirmó el tratamiento de {item}.",
    "review.rejected": "El auditor rechazó la propuesta para {item}; el punto sigue pendiente.",
    "review.run.instructions": (
        "Registre lo que la evidencia de AWS no puede determinar con review_item_question, "
        "sin inventar un tratamiento. Registre las observaciones citadas con "
        "review_finding_propose; siguen siendo hallazgos propuestos. Termine con "
        "review_run_summary; ofrezca review_run_accept_all o review_run_reject_all con "
        "confirmación del auditor, o decisiones individuales. Nunca decida por el auditor. "
        "No se puede cargar ni sustituir una referencia normativa mientras esta ejecución esté "
        "abierta: la ejecución se cierra cuando todas las propuestas están decididas o cuando "
        "el auditor la termina con review_run_end. Tras una ejecución enfocada terminada, si la "
        "referencia cambió, sus propuestas pendientes pueden rechazarse ahora o aceptarse en una "
        "nueva ejecución de revisión."
    ),
    "review.run.question_saved": "Pregunta abierta guardada para {item}: {question}",
    "review.run.finding_saved": "Hallazgo propuesto guardado: {finding}",
    "review.run.summary": (
        "Revisión automática de {phase}\nPendientes: {pending}\nAceptadas: {accepted}\n"
        "Rechazadas: {rejected}\nPuntos tratados por el auditor: {auditor}\n"
        "Preguntas abiertas: {questions}"
    ),
    "review.run.confirm": (
        "¿Confirma {action} todas las propuestas pendientes de {phase}?\n{proposals}\n"
        "Referencia: {reference}"
    ),
    "review.run.empty": "No hay propuestas pendientes en esta revisión de fase.",
    "review.run.stale": "La revisión cambió; solicite la decisión de nuevo.",
    "review.run.decided": "El auditor confirmó la decisión para {count} propuestas.",
    "review.run.rejection_reason": "Rechazada por el auditor en la revisión integral",
    "review.run.retry_confirm": (
        "¿Permite una nueva propuesta del asistente para el punto rechazado {item}? "
        "Referencia: {reference}"
    ),
    "review.run.retry_saved": "El auditor autorizó una nueva propuesta para {item}.",
    "review.relation.instructions": (
        "Consulte cada control normativo con framework_control; proponga cada control "
        "normativo relacionado "
        "con review_relation_propose (supported, contradicted o not_determinable). "
        "Cite identificadores de puntos y hallazgos, no el texto normativo como evidencia. "
        "Una contradicción requiere un hallazgo propuesto o aceptado. Registre solo los "
        "identificadores no relacionados con review_annex_record una vez por ejecución. "
        "Las relaciones son propuestas hasta que las confirme el auditor. "
        "Nunca emita un veredicto de cumplimiento."
    ),
    "review.relation.reference": "Referencia normativa cargada: {framework}, {version}. IDs: {ids}",
    "review.relation.saved": "Relación propuesta por el asistente para {requirement}.",
    "review.relation.annex_saved": "Controles normativos no revisados (solo ids): {ids}",
    "review.relation.missing": "La relación ya no está pendiente en esta ejecución.",
    "review.relation.confirm": (
        "¿Confirma {action} la relación {requirement}? Estado: {state}; explicación: "
        "{explanation}. Referencia: {reference}"
    ),
    "review.relation.decided": "El auditor confirmó la decisión para {requirement}.",
    "review.relation.summary": (
        "Relaciones pendientes: {pending}\nRelaciones aceptadas: {accepted}\n"
        "Relaciones rechazadas: {rejected}\nControles normativos no revisados (solo ids): {annex}"
    ),
    "framework.dialog": (
        "Referencia normativa de esta fase (no evidencia del cliente). {existing}\n"
        "Formato esperado y ejemplo sintético:\n{schema}\n{focus_rule}\n"
        "Elija replace con la ruta de un JSON local, reuse o without para continuar."
    ),
    "framework.focus_rule": (
        "Regla de enfoque: las propuestas de elementos y de hallazgos usan el review_focus de "
        "nivel superior; un control con su propio review_focus limita solo sus relaciones a "
        "ese enfoque."
    ),
    "framework.open_run_refused": (
        "Referencia normativa no cargada ni sustituida: hay una ejecución de revisión abierta "
        "para esta fase. Complétela (todas las propuestas decididas) o ciérrela con "
        "review_run_end, y después cargue la referencia e inicie una nueva revisión automática "
        "de fase."
    ),
    "review.run.end_confirm": (
        "¿Terminar la ejecución de revisión abierta para esta fase? Las propuestas sin decidir "
        "siguen pendientes y pueden decidirse. Después podrá cargarse una referencia normativa "
        "e iniciarse una nueva revisión automática de fase."
    ),
    "review.run.ended": (
        "Ejecución de revisión terminada. Las propuestas sin decidir siguen pendientes."
    ),
    "review.run.none_open": "No hay ejecución de revisión abierta para esta fase.",
    "framework.existing": "Ya hay una referencia cargada; puede reutilizarla o sustituirla.",
    "framework.missing": "No hay referencia cargada.",
    "framework.bundled": "Referencia incluida para esta fase: {path}",
    "framework.bundled_changed": (
        "La referencia incluida cambió desde que se cargó para esta fase: reuse mantiene la "
        "copia cargada; replace carga la nueva."
    ),
    "framework.mismatch": (
        "La referencia normativa {framework} versión {version} difiere del marco del proyecto "
        "{expected}. ¿Cargarla igualmente?"
    ),
    "framework.without": "Se continúa sin referencia normativa.",
    "framework.no_framework": (
        "Este proyecto no tiene marco normativo, así que la revisión continúa sin referencia "
        'normativa. Para definirlo, ejecuta `drystone project framework {slug} "PCI DSS v4.0.1"` '
        "y vuelve a iniciar la revisión."
    ),
    "framework.not_offered": (
        "No se mostró el diálogo de referencia normativa: no se eligió ninguna referencia, así que "
        "no se inició ninguna revisión. Vuelva a iniciar la revisión automática desde un cliente "
        "que muestre el diálogo."
    ),
    "framework.confirmation_unavailable": (
        "Este cliente no puede mostrar al auditor un diálogo de confirmación, así que no se "
        "cargó ni inició nada. Use un cliente que admita diálogos de confirmación."
    ),
    "review.reference_not_started": (
        "Revisión automática de fase no iniciada: se canceló el diálogo de referencia normativa. "
        "Respóndalo con replace, reuse o without para iniciar la revisión."
    ),
    "review.snapshot_used": (
        "Instantánea de evidencia usada: {snapshot} (la instantánea completa vigente)."
    ),
    "review.citation_not_current": (
        "Aviso: cita {snapshots}, que no es la instantánea completa vigente {current}; "
        "ese dato puede ser de otra fecha."
    ),
    "framework.reused": "Referencia normativa existente reutilizada.",
    "framework.loaded": "Referencia normativa cargada.",
    "framework.error": (
        "Referencia normativa inválida en {path} "
        "(id del control normativo: {requirement_id}): {reason}."
    ),
    "framework.reason.object": "se esperaba un objeto",
    "framework.reason.unknown": "campo desconocido",
    "framework.reason.required": "falta un campo obligatorio",
    "framework.reason.nonempty": "se esperaba una cadena no vacía",
    "framework.reason.nonempty_list": "se esperaba una lista no vacía",
    "framework.reason.duplicate": "id duplicado",
    "framework.reason.string": "se esperaba una cadena",
    "framework.reason.list": "se esperaba una lista",
    "framework.reason.missing": "no hay referencia guardada",
    "framework.reason.replace": (
        "la referencia guardada no es válida; sustitúyela por un JSON válido"
    ),
    "framework.write_failed": "No se pudo guardar la referencia normativa; no se cargó nada.",
    "framework.reason.unreadable": "archivo ilegible",
    "framework.reason.empty": "archivo vacío",
    "framework.reason.oversized": "el archivo supera 2 MB",
    "framework.reason.invalid": "JSON inválido o archivo ilegible",
    "framework.none": "No hay referencia normativa cargada; no responda de memoria.",
    "framework.no_match": "Ningún control normativo coincide en la referencia cargada.",
    "framework.invalid_query": "Introduzca una consulta no vacía, una página y un tamaño válidos.",
    "framework.label": (
        "Referencia normativa (no evidencia del cliente): {framework}, versión {version}, "
        "fase {phase}"
    ),
    "transfer.gpg_missing": "gpg no está instalado",
    "transfer.gpg_failed": "Falló el cifrado/descifrado gpg",
    "transfer.not_passphrase_encrypted": (
        "El archivo no es una exportación de snapshot cifrada con contraseña"
    ),
    "transfer.capture_time_invalid": (
        "La hora de captura de un snapshot no es válida o está en el futuro"
    ),
    "transfer.no_finished_full": "No hay snapshot de evidencia completo",
    "transfer.inventory_missing": "Falta el inventario vinculado",
    "transfer.duplicate_records": "Registros de snapshot duplicados",
    "transfer.unfinished": "Snapshot incompleto o inseguro",
    "transfer.integrity_failed": "Falló la integridad del snapshot",
    "transfer.role_mismatch": "Rol del snapshot incorrecto",
    "transfer.identity_mismatch": "Identidad del snapshot incorrecta",
    "transfer.output_exists": "El archivo de salida ya existe: {path}",
    "transfer.pack_failed": "No se puede empaquetar el snapshot",
    "transfer.unsafe_file": "Archivo inseguro en el snapshot",
    "transfer.unsafe_path": "Ruta insegura en el archivo",
    "transfer.invalid_descriptor": "Descriptor inválido",
    "transfer.invalid_archive": "Formato de archivo inválido (se requiere tar sin compresión)",
    "transfer.outside_layout": "Archivo fuera del snapshot",
    "transfer.unsafe_entry": "Entrada insegura en el archivo",
    "transfer.archive_limit": "Límite del archivo excedido",
    "transfer.duplicate_entry": "Entrada duplicada",
    "transfer.unsupported_descriptor": "Descriptor no compatible",
    "transfer.account_partition_mismatch": "Cuenta o partición incorrecta",
    "transfer.invalid_list": "Lista de snapshots inválida",
    "transfer.folder_mismatch": "Carpetas de snapshots incorrectas",
    "transfer.invalid_record": "Registro de snapshot inválido",
    "transfer.invalid_name": "Nombre de snapshot inválido",
    "transfer.descriptor_mismatch": "Descriptor del snapshot incorrecto",
    "transfer.invalid_role": "Rol del snapshot inválido",
    "transfer.family_mismatch": "Familia de snapshots incorrecta",
    "transfer.regions_mismatch": "Regiones incorrectas",
    "transfer.invalid_logbook": "Bitácora inválida",
    "transfer.unsafe_directory": "Carpeta de snapshots insegura",
    "transfer.name_conflict": "Conflicto de nombre de snapshot",
    "transfer.export_success": "Exportación de snapshot: {path}",
    "transfer.import_success": "Importados: {imported}; ya presentes: {skipped}",
    "transfer.invalid_target": "Elige un proyecto existente o --new, no ambos",
    "update.available.checkout": (
        "Hay una versión nueva de Drystone ({new}; tienes {current}). "
        "Actualiza con: git -C {path} pull && uv tool install --editable {path} --reinstall"
    ),
    "update.available.release": (
        "Hay una versión nueva de Drystone ({new}; tienes {current}): {url}"
    ),
    "transfer.invalid_project_name": "Nombre de proyecto importado inválido",
    "transfer.project_exists": "El proyecto {name} ya existe",
    "transfer.project_creation_failed": "No se pudo crear el proyecto importado",
    "transfer.imported_project": (
        "Proyecto importado: haz la captura en el equipo con acceso e importa aquí "
        "el nuevo snapshot; la captura, los reintentos y las consultas en vivo a AWS "
        "no están disponibles."
    ),
    "transfer.imported_status": (
        "Proyecto importado (sin conexión; captura en el equipo con acceso)."
    ),
    "exposure.count.undetermined": "no determinado",
    "compute.outside_inventory": (
        "El inventario fuera del alcance confirmado en las regiones habilitadas "
        "({regions} regiones): instancias EC2={instances}, funciones Lambda={functions}, "
        "repositorios ECR={repositories}, "
        "clústeres ECS={ecs}, clústeres EKS={eks}; {missing} resultados ausentes o incompletos. "
        "Estos recuentos no verifican configuración, roles, imágenes, parches ni cobertura "
        "de escaneo fuera del alcance confirmado. Las citas de esta página son una muestra "
        "acotada; consulte el índice de evidencia para cada región y fuente."
    ),
    "inventory.count_basis.1.4": (
        "Los recuentos de esta tabla excluyen los recursos de red predeterminados creados por AWS, "
        "incluida la tabla de rutas principal y el grupo de seguridad predeterminado."
    ),
    "inventory.count_basis.1.5": (
        "Los recuentos de red incluyen las tablas de rutas y los grupos de seguridad creados "
        "por defecto donde se listan; las filas de VPC describen VPC no predeterminadas "
        "del alcance confirmado."
    ),
    "inventory.default_outside": (
        "El inventario de regiones habilitadas muestra {count} regiones con VPC predeterminadas "
        "fuera del alcance confirmado ({regions} regiones habilitadas fuera); no se ha verificado "
        "su detalle de red."
    ),
    "segmentation.filters_empty": (
        "{region}: No se encontraron filtros de métricas (recogida vacía); esto no prueba ni "
        "descarta el uso de CloudWatch Logs. No es un hueco de recogida."
    ),
    "exposure.api.undetermined": (
        "No se determina el número de API sin autenticación donde faltan datos de origen; "
        "el recuento siguiente solo cubre rutas clasificadas."
    ),
    "exposure.policy.undetermined": (
        "No se determinan los hallazgos de acceso externo sin analizador activo y fuente de "
        "hallazgos completa; cero no demuestra ausencia de acceso externo."
    ),
    "exposure.edge.undetermined": (
        "No se determina la elusión del origen donde se desconoce el enrutamiento o faltan "
        "datos; el recuento siguiente solo incluye elusiones comprobadas."
    ),
    # Items 9.8, 9.9 and 9.12 (alert chains, notification reach and lead).
    "alert.yes": "sí",
    "alert.no": "no",
    "alert.count.confirmed": "confirmadas",
    "alert.count.pending": "pendientes",
    "alert.family.access": "Acceso",
    "alert.family.identity": "Identidad",
    "alert.family.log_tampering": "Manipulación de registros",
    "alert.family.keys": "Claves",
    "alert.family.data": "Datos",
    "alert.family.network": "Red",
    "alert.family.organization": "Organización",
    "alert.family.storage_policy": "Política de almacenamiento",
    "alert.family.unauthorized_calls": "Llamadas no autorizadas",
    "alert.family.console_without_mfa": "Consola sin MFA",
    "alert.target.root_use": "uso de la cuenta root",
    "alert.target.logging_changes": "cambios en el registro",
    "alert.alarm.active": "activa",
    "alert.alarm.inactive": "inactiva (acciones deshabilitadas)",
    "alert.alarm.missing": "ausente",
    "alert.alarm.unverified": "no verificada (matemática de métricas o dimensiones)",
    "alert.action.topic": "tema de notificación propio",
    "alert.action.outside": "fuera del inventario (otra cuenta u otra región)",
    "alert.action.mixed": "tema propio y fuera del inventario",
    "alert.action.non_sns": "no SNS (no es una notificación)",
    "alert.action.none": "ninguna",
    "alert.topic.none": "sin suscripción confirmada",
    "alert.topic.single": "destino único",
    "alert.topic.unlinked": "sin alarma vinculada",
    "alert.status.not_collected": "no recogido",
    "alert.status.access_denied": "acceso denegado",
    "alert.status.error": "error",
    "alert.status.malformed": "malformado",
    "alert.status.service_disabled": "servicio deshabilitado",
    "alert.status.unknown": "desconocido",
    "alert.filters_only": (
        "Filtros: solo se admiten región exacta y resource_type (una familia, punto 9.8); "
        "el punto 9.12 no admite filtros."
    ),
    "alert.resource_type.invalid": (
        "resource_type debe ser una familia del punto 9.8: access, identity, "
        "log_tampering, keys, data, network, organization, storage_policy, "
        "unauthorized_calls o console_without_mfa."
    ),
    "alert.withheld": "Evidencia de cadenas de alerta retenida por la puerta de privacidad.",
    "alert.unavailable": "No se pudo leer la evidencia de cadenas de alerta.",
    "service_event.resource_type.invalid": (
        "resource_type debe ser un tipo de origen de eventos de servicio: db-instance, "
        "db-cluster, db-parameter-group, db-security-group, db-snapshot, "
        "db-cluster-snapshot, other o directory."
    ),
    "service_event.withheld": (
        "Evidencia de notificaciones de eventos de servicio retenida por la puerta de privacidad."
    ),
    "service_event.unavailable": (
        "No se pudo leer la evidencia de notificaciones de eventos de servicio."
    ),
    "alert.no_rows": "Ninguna fila guardada coincide con la selección.",
    "alert.summary.alarm": (
        "Familias con una alarma activa y una acción de notificación: {covered} de "
        "{total}. Alarma de uso de root: {root}. Alarma de cambios en el registro: "
        "{logging}. Cadenas que llegan a una suscripción confirmada: {reach}."
    ),
    "alert.filters.alarm": (
        "Filtros: región exacta y/o resource_type (access, identity, log_tampering, keys, "
        "data, network, organization, storage_policy, unauthorized_calls o "
        "console_without_mfa). Los filtros solo cambian las filas."
    ),
    "alert.limits.alarm": (
        "Límites: un filtro cuenta solo si su patrón nombra un evento de la familia, "
        "existe una alarma habilitada sobre su métrica y esa alarma tiene una acción de "
        "notificación. Los patrones se comparan por nombre de evento, no se evalúan. No "
        "se leen contenidos de registros. El punto 9.10 (detectabilidad de rutas de "
        "ataque) es obligatorio una vez cerrada la fase 8. Las propuestas solo cubren "
        "uso de root y cambios en el registro. Las llamadas no autorizadas se reconocen por "
        "UnauthorizedOperation o AccessDenied; la consola sin MFA exige ConsoleLogin y "
        "MFAUsed en el patrón guardado. Las familias nuevas no proponen hallazgos."
    ),
    "alert.summary.topic": (
        "Temas de notificación: {topics}. Con suscripción confirmada: {confirmed}. Sin "
        "ninguna: {none}. Destino único: {single}. Acciones de alarma fuera del "
        "inventario: {outside}."
    ),
    "alert.limits.negated": (
        "Los nombres negados (!= o NOT) en un patrón nunca cuentan como cobertura."
    ),
    "alert.limits.unverified": (
        "No verificado: las alarmas con matemática de métricas o dimensiones, y las acciones "
        "de alarma que son temas SNS de otra cuenta o región, son límites declarados. No se "
        "propone hallazgo para los objetivos de uso de root o cambios en el registro que "
        "cubren."
    ),
    "alert.filters.topic": "Filtros: solo región exacta. Los filtros solo cambian las filas.",
    "alert.limits.topic": (
        "Límites: las suscripciones se cuentan por estado. Cada una muestra su protocolo y "
        "su destino minimizado: la dirección, los últimos cuatro dígitos de un teléfono, el "
        "nombre de host web o el ARN del extremo. Propietarios, ARN de suscripción, rutas, "
        "consultas y datos de usuario de las URL nunca se muestran. "
        "Los temas de otras cuentas no están inventariados. Una suscripción confirmada no "
        "demuestra que alguien lea los mensajes. Este punto no propone hallazgos."
    ),
    "alert.lead.notice": (
        "Solo pistas, no hallazgos: el contacto de seguridad y el procedimiento de "
        "respuesta son controles de proceso que la configuración no muestra."
    ),
    "alert.lead.summary": (
        "Solo pistas: este punto no propone hallazgos. Pregunte al cliente por el "
        "contacto de seguridad y el procedimiento de respuesta."
    ),
    "alert.lead.counts": (
        "Temas de notificación con suscripción confirmada: {confirmed} de {topics}. "
        "Cadenas con alarma activa y acción de notificación: {chains}."
    ),
    "alert.filters.lead": "Filtros: ninguno. Este punto no admite filtros.",
    "alert.limits.lead": (
        "Límites: no se lee de la cuenta el contacto de seguridad ni el procedimiento de "
        "respuesta; la configuración por sí sola no los muestra."
    ),
    "alert.row.family_missing": (
        "{family} | {region} | ningún filtro de métrica nombra un evento de la familia en "
        "esta región"
    ),
    "alert.row.pattern": (
        "Patrón | {family} | {region} | nombra un evento de la familia | uso de root: {root}"
    ),
    "alert.row.alarm": "Alarma | {family} | {region} | {state}",
    "alert.row.action": "Acción | {family} | {region} | {action} | cubierta: {covered}",
    "alert.row.subscription": (
        "Suscripción | {family} | {region} | {confirmed_label}={confirmed} | "
        "{pending_label}={pending}"
    ),
    "alert.row.topic": (
        "Tema | {region} | {name} | {confirmed_label}={confirmed} | "
        "{pending_label}={pending} | alarmas vinculadas: {links} | {flags}"
    ),
    "alert.row.destination": (
        "Destino | {region} | {name} | protocolo {protocol} | {state} | {destination}"
    ),
    "alert.destination.none": "no conservado",
    "alert.destination.unknown": "desconocido",
    "alert.row.outside": (
        "Acción de alarma | {region} | fuera del inventario (otra cuenta, otra región o "
        "no SNS): {count}"
    ),
    "alert.row.limit": "Límite | {region} | {evidence}: {status}",
    "alert.proposal.title": "Brecha en cadena de alerta: {target}",
    "alert.proposal.missing": (
        "Ningún filtro de métrica para {target} tiene una alarma activa con acción de "
        "notificación en la evidencia guardada."
    ),
    "alert.proposal.unconfirmed": (
        "Las alarmas de {target} no notifican a ningún tema con suscripción confirmada en la "
        "evidencia guardada."
    ),
    # Items 9.6 and 9.7 (detection coverage and findings).
    "detection.none": "ninguno",
    "detection.yes": "sí",
    "detection.no": "no",
    "detection.details": "Detalles completos con citas: páginas 2–{total}.",
    "detection.no_rows": "Ninguna fila guardada coincide con la selección.",
    "detection.filters_only": (
        "Filtros: solo se admiten región exacta y resource_type en los puntos 9.6 y 9.7."
    ),
    "detection.resource_type.invalid": (
        "resource_type desconocido para este punto; vea la lista de filtros del punto."
    ),
    "detection.withheld": "Evidencia de detección retenida por el control de privacidad.",
    "detection.unavailable": "No se pudo leer la evidencia de detección.",
    "detection.coverage.summary": (
        "Resumen: {regions} regiones habilitadas | GuardDuty habilitado en {guard} | "
        "Security Hub habilitado en {hub} | grabador de Config habilitado en {recorder} | "
        "regiones con un servicio apagado y recursos: {gaps} (hallazgos medios "
        "propuestos)"
    ),
    "detection.coverage.summary_in_scope": (
        "Resumen: {regions} regiones en el alcance | GuardDuty habilitado en {guard} | "
        "Security Hub habilitado en {hub} | grabador de Config habilitado en {recorder} | "
        "regiones con un servicio apagado y recursos: {gaps} (hallazgos medios "
        "propuestos)"
    ),
    "detection.coverage.filters": (
        "Filtros: región exacta y/o resource_type (guardduty, securityhub, config, "
        "config_delivery o config_aggregator). Los filtros solo afectan a las filas; el "
        "resumen y los límites describen la cuenta."
    ),
    "detection.coverage.limits": (
        "Límites: solo presencia de configuración, leída de la evidencia guardada. "
        "Inspector es el punto 6.8 y Macie los puntos 7.12 y 7.13; no se repiten aquí. La "
        "evidencia no legible es un límite, nunca un resultado limpio. Nunca se muestran "
        "identificadores de recursos, buckets de entrega ni texto de hallazgos."
    ),
    "detection.findings.summary": (
        "Resumen: {rows} filas | hallazgos abiertos CRITICAL o HIGH: {high} | reglas de "
        "Config no conformes: {noncompliant}"
    ),
    "detection.findings.filters": (
        "Filtros: región exacta y/o resource_type (guardduty, securityhub o "
        "config_rules). Los filtros solo afectan a las filas."
    ),
    "detection.findings.limits": (
        "Límites: solo recuentos agregados. Abierto significa activo con flujo de trabajo "
        "NEW, NOTIFIED o un estado no reconocido (UNKNOWN). Los recuentos cubren solo esta "
        "cuenta y región; un administrador delegado o un agregador de regiones no añade "
        "otras cuentas ni regiones. Las edades se cuentan desde la fecha de creación. No se "
        "lee ni muestra ningún título, descripción, recurso ni dirección de hallazgo. Este "
        "punto no propone hallazgos; si alguien los revisa es una pregunta para el cliente."
    ),
    "detection.row.guard": "GuardDuty | {region} | {state} | características: {features}",
    "detection.row.hub": "Security Hub | {region} | {state} | estándares listos: {ready}",
    "detection.row.recorder": "Grabador de AWS Config | {region} | {state}",
    "detection.row.delivery": "Entrega de Config | {region} | {state} | canales: {channels}",
    "detection.row.aggregator": (
        "Agregador de Config | {region} | agregadores: {count} | todas las regiones: {all_regions}"
    ),
    "detection.row.resources": "Recursos | {region} | {state}",
    "detection.row.resources_count": "presentes (recuento {count})",
    "detection.row.resources_none": "ninguno guardado",
    "detection.row.limit": "Límite | {region} | {evidence}: {status}",
    "detection.row.findings_guard": (
        "Hallazgos abiertos de GuardDuty | {region} | detectores habilitados: {detectors} "
        "| por gravedad: {counts}"
    ),
    "detection.row.findings_hub": (
        "Security Hub | {region} | abiertos por gravedad: {open} | CRITICAL o HIGH "
        "abiertos por edad: {high_ages} | activos por tipo: {types} | activos por flujo "
        "de trabajo: {workflows} | activos por edad: {ages}"
    ),
    "detection.row.findings_rules": "Reglas de Config | {region} | {counts}",
    "detection.state.enabled": "habilitado",
    "detection.state.not_enabled": "no habilitado",
    "detection.state.unknown": "desconocido",
    "detection.state.not_configured": "no configurado",
    "detection.state.delivering": "entregando",
    "detection.state.failing": "con fallos",
    "detection.status.not_collected": "no recogido",
    "detection.status.access_denied": "acceso denegado",
    "detection.status.error": "error",
    "detection.status.malformed": "malformado",
    "detection.status.service_disabled": "servicio deshabilitado",
    "detection.status.unknown": "desconocido",
    "detection.proposal.title": "Servicio de detección apagado en una región con recursos",
    "detection.proposal.row": "{region}: {services} apagado donde existen {count} recursos",
    # On-demand report labels (drystone/report).
    "report.iam.exact_filters": "Filtros exactos: {filters}",
    "report.title": "Informe bajo demanda",
    "report.draft": "Entregable preliminar (borrador)",
    "report.masked": "Cuentas enmascaradas",
    "report.project": "Proyecto",
    "report.name": "Nombre",
    "report.scope": "Alcance",
    "report.state": "Estado",
    "report.row_range": "Filas {start}–{end}",
    "report.date": "Fecha",
    "report.snapshot": "Instantánea",
    "report.not_recorded": "no registrada",
    "report.index": "Índice",
    "report.executive_summary": "Resumen ejecutivo",
    "report.findings": "Hallazgos",
    "report.evidence": "Evidencias",
    "report.limits": "Límites",
    "report.agent_comment": "Comentario del agente",
    "report.agent_text": "Texto del agente",
    "report.citations": "Evidencias citadas",
    "report.full_data": "Datos completos",
    "report.sources": "Fuentes",
    "report.table.yes": "Sí",
    "report.table.no": "No",
    "report.table.entries": "{count} entradas",
    "report.table.field": "Campo",
    "report.table.value": "Valor",
    "report.view.caption.inventory": "Inventario de identidades",
    "report.view.caption.mfa": "Usuarios de consola y MFA",
    "report.view.col.user": "Usuario",
    "report.view.col.type": "Tipo",
    "report.view.col.console": "Consola",
    "report.view.col.mfa": "MFA",
    "report.view.col.active_keys": "Claves activas",
    "report.view.col.admin": "Admin",
    "report.view.col.direct_policies": "Políticas directas",
    "report.view.class.person": "Persona",
    "report.view.class.service": "Servicio",
    "report.view.class.third_party": "Tercero",
    "report.table.capped": "mostrando {shown} de {total} filas",
    "report.view.caption.credentials": "Antigüedad de credenciales",
    "report.view.caption.identities": "Identidades inactivas",
    "report.view.col.credential": "Credencial",
    "report.view.col.status": "Estado",
    "report.view.col.last_use": "Último uso",
    "report.view.col.age": "Antigüedad (días)",
    "report.view.col.over": "Supera el umbral",
    "report.view.col.identity": "Identidad",
    "report.view.col.console_use": "Último uso de consola",
    "report.view.col.key_use": "Último uso de claves",
    "report.view.col.unused": "Días sin uso",
    "report.view.credential.password": "Contraseña",
    "report.view.credential.key": "Clave {slot}",
    "report.view.status.enabled": "Habilitada",
    "report.view.status.disabled": "Deshabilitada",
    "report.view.status.active": "Activa",
    "report.view.status.inactive": "Inactiva",
    "report.view.status.unknown": "Desconocido",
    "report.view.use.none": "Sin uso registrado",
    "report.view.use.not_collected": "No recogido",
    "report.view.type.user": "Usuario",
    "report.view.type.role": "Rol",
    "report.readable_note": "Este ítem no tiene tabla legible; los datos están en Datos completos.",
    "report.page": "Página {page} de {pages}",
    "report.notice.info": "Nota",
    "report.notice.warning": "Aviso",
    "report.notice.limit": "Límite",
    "report.row_cap": "mostrando {shown} de {total} filas; el informe del ítem tiene el resto",
    "report.row_cap_from": (
        "mostrando {shown} de {total} filas, desde la fila {start}; "
        "el informe del ítem tiene el resto"
    ),
    "report.finding.accepted": "Hallazgo aceptado",
    "report.finding.to_revalidate": "A revalidar",
    "report.finding.provisional": "Propuesta provisional",
    "report.finding.judgement": "Juicio confirmado",
    "report.finding.hypothesis": "Hipótesis (sin confirmar)",
    "report.finding.lead": "Pista",
    "report.finding.client_question": "Pregunta al cliente",
    "report.finding.not_applicable": "n/d",
    "diagram.context": "Fase activa: {phase}\nÍtem activo: {item}",
    "diagram.context_unset": "sin definir",
    "diagram.context_failed": "El contexto del diagrama no está disponible.",
    "diagram.created": "Diagrama creado: {path}",
    "diagram.list_empty": "No hay diagramas guardados.",
    "diagram.list_header": "Diagramas guardados ({count}):",
    "diagram.list_current": "vigente",
    "diagram.list_stale": "desactualizado",
    "diagram.list_failed": "La lista de diagramas no está disponible.",
    "diagram.project": "Diagrama rechazado: el proyecto no está disponible.",
    "diagram.type": "Diagrama rechazado: selecciona un tipo de diagrama nativo de Archify.",
    "diagram.install": (
        "Diagrama no disponible. Instala Archify, Node.js y Chrome o Chromium. "
        "Si hace falta, indica el ejecutable de Archify en DRYSTONE_ARCHIFY y el del "
        "navegador en ARCHIFY_CHROME."
    ),
    "diagram.repair": "Archify rechazó el diagrama. Corrige el candidato y vuelve a intentarlo.",
    "diagram.failed": "No se pudo crear el diagrama con seguridad; no se guardó ningún diagrama.",
    "diagram.refused": "Diagrama rechazado. Corrige estos elementos; no se guardó ningún diagrama:",
    "diagram.shape": "se esperaba un elemento o una lista de elementos de Archify",
    "diagram.duplicate": "el identificador del elemento está duplicado",
    "diagram.unknown_field": "campo de nivel superior desconocido para este tipo de diagrama",
    "diagram.missing_id": "no hay ningún elemento con ese identificador",
    "diagram.boundary_kind": (
        "usa solo límites de región o de grupo de seguridad; dibuja las VPC y las subredes "
        "como componentes dentro del límite de la región"
    ),
    "diagram.boundary_region": "un límite de región debe nombrar la región de AWS citada",
    "diagram.boundary_group": "la cita no identifica el grupo de seguridad indicado",
    "diagram.boundary_group_ambiguous": (
        "las citas identifican distintos grupos de seguridad; usa un solo identificador"
    ),
    "diagram.boundary_members": "la evidencia citada no muestra todos los miembros del límite",
    "diagram.uncited": "falta una cita de instantánea",
    "diagram.citation_shape": "se esperaba una cita de instantánea",
    "diagram.unavailable": "la evidencia falta, no se recopiló o no está en la instantánea actual",
    "diagram.unsupported": "el elemento no aparece en la evidencia citada",
    "diagram.citation": "cita {index}: {reason}",
    "diagram.marking": "usa inference o auditor_statement en lugar de citas",
    "diagram.marking_label": "un elemento marcado necesita una etiqueta visible",
    "diagram.links": "elimina los enlaces, las marcas gráficas y las referencias al repositorio",
    "diagram.external_url": (
        "elimina los enlaces, las marcas gráficas y las referencias al repositorio con URL; "
        "no se permiten esquemas de URL ni referencias relativas al protocolo en ningún campo"
    ),
    "diagram.legend": "Estado de la evidencia",
    "diagram.inference": "Inferencia (no verificada)",
    "diagram.auditor_statement": "Declaración del auditor (no verificada)",
    "report.tool.created": "Informe creado: {path}",
    "report.tool.reopen_only": "Para abrirlo: el botón «Abrir último informe» del panel de "
    "Drystone, o drystone project reports {slug} --latest.",
    "report.tool.reopen": "Drystone lo abre en el navegador. Para volver a abrirlo: el botón "
    "«Abrir último informe» del panel de Drystone, o drystone project reports {slug} --latest.",
    "report.tool.items": "Ítems: {count}",
    "report.tool.blocks": "Bloques: {counts}",
    "report.tool.warnings": "Avisos:",
    "report.tool.failed": "Informe no creado: {reason}",
    "report.tool.empty": "No hay informes en este proyecto.",
    "report.tool.list_header": "Informes ({count}):",
    "report.tool.snapshot": "foto",
    "report.tool.masked": "enmascarado",
    "report.tool.state.current": "vigente",
    "report.tool.state.outdated": "desactualizado (cambiaron hechos, bitácora o foto)",
    "report.tool.state.unknown": "desconocido (falta el archivo auxiliar o es ilegible)",
    "report.error.blocks": "como máximo {count} bloques libres",
    "report.error.filter_size": "un valor de filtro debe tener como máximo {count} caracteres",
    "report.error.filter_chars": (
        "un valor de filtro no puede contener caracteres de control ni invisibles"
    ),
    "report.error.unsafe_scope": (
        "el alcance del informe contiene un ID de cuenta, correo, dirección IP o credencial; "
        "no se creó el informe"
    ),
    "report.error.repeated": "los ids de ítem no se pueden repetir: {ids}",
    "report.error.title": "el título no puede contener un id de cuenta, en ninguna forma escrita",
    "report.error.free_text": (
        "el texto libre es demasiado grande: como máximo {count} caracteres en total"
    ),
    "report.error.too_large": "el informe es demasiado grande (más de {mb} MB)",
    "report.error.page_budget": "más de {pages} páginas; use un filtro o un informe menor",
    "report.error.time_budget": "más de 90 segundos; use un filtro o un informe menor",
    "report.summary.remaining": "Resto de ítems y límites",
    "report.summary.findings_heading": "Entre los principales hallazgos destacan:",
    "report.summary.risk": "Nivel de riesgo: {level}",
    "report.summary.level.high": "Alto",
    "report.summary.level.moderate": "Moderado",
    "report.summary.level.low": "Bajo",
    "report.summary.part.assessment": "valoración general",
    "report.summary.part.recommendations": "recomendaciones",
    "report.summary.part.closing": "cierre",
    "report.summary.no_highlights": "No se han detectado hallazgos destacables.",
    "report.highlight.active_keys": "{name} · {count} claves de acceso activas, sin consola",
    "report.highlight.admin_no_mfa": "{name} · administrador sin MFA",
    "report.highlight.credential_age": ("{name} · {credential} · {days} días · umbral {threshold}"),
    "report.highlight.unused": "{name} · {days} días sin uso · umbral {threshold}",
    "report.error.summary_no_highlights": (
        "este alcance no tiene hallazgos destacados, así que el resumen ejecutivo solo "
        "lleva valoración general y cierre, sin hallazgos ni recomendaciones"
    ),
    "report.error.summary_points": (
        "el resumen ejecutivo necesita al menos un hallazgo principal que nombre un id de "
        "hecho destacado; ids de este alcance: {ids}"
    ),
    "report.error.summary_highlight": (
        "id de hecho destacado desconocido {id}; ids permitidos: {ids}"
    ),
    "report.error.summary_repeated": (
        "el hecho destacado {id} aparece más de una vez en el resumen ejecutivo"
    ),
    "report.error.summary_proposals": (
        "un hallazgo propuesto de severidad media o superior debe nombrarlo un hallazgo "
        "principal; ids de hecho destacado sin nombrar: {ids}"
    ),
    "report.error.summary_part": "al resumen ejecutivo le falta su parte de {part}",
    "report.error.summary_risk": (
        "el resumen ejecutivo nombra el nivel de riesgo {named}, pero el de este alcance "
        "es {level}; quite esa expresión"
    ),
    "report.tool.highlights": (
        "Hechos destacados de este alcance, del más grave al menos. Cada hallazgo "
        "principal del resumen nombra los ids de hecho en que se apoya, con su redacción."
    ),
    "report.tool.highlights_none": (
        "No hay hechos destacados en este alcance: el resumen ejecutivo solo lleva "
        "valoración general y cierre."
    ),
    "report.tool.risk": "Nivel de riesgo de este alcance: {level}. Su texto no nombra otro nivel.",
    "report.counter.findings": "hallazgos",
    "report.counter.evidence_collected": "evidencia recogida",
    "report.counter.evidence_not_collected": "evidencia no recogida o con error",
    "report.note.agent_added": (
        "añadido por el agente: sin hallazgos relevantes, se muestra por su comentario citado"
    ),
    "report.note.more_relevant": "y {count} ítems relevantes más; pídelos por separado",
    "report.note.without_relevant": "{count} ítems sin puntos relevantes",
    "report.note.not_collected": (
        "límites: {count} ítems no recogidos o con error; la completitud de cada ítem no se "
        "evalúa en este resumen, pide el detalle del ítem para verla"
    ),
    "report.error.detail": "detail debe ser summary o full",
    "report.error.summary_scope": (
        "detail summary no admite filtros ni desplazamiento de filas; "
        "pide detail full para las páginas"
    ),
    "report.error.filter_items": (
        "los filtros solo se aplican a los ítems {accepted}; estos ítems no los admiten: {items}. "
        "El informe se puede crear sin filtros."
    ),
    "report.error.filter_items_none": (
        "ningún ítem admite estos filtros: {items}. El informe se puede crear sin filtros."
    ),
    "report.error.filter_phases": (
        "ningún ítem de {phases} admite estos filtros. El informe se puede crear sin filtros."
    ),
    "report.error.summary_findings": (
        "detail summary siempre lista los hallazgos; mantén include_findings"
    ),
    "report.error.added": "el agente solo puede añadir un ítem a un resumen",
    "report.error.phases_scope": (
        "indica un solo alcance: ítems, una fase, una lista de fases o todas las fases"
    ),
    "report.error.phases_repeated": "los ids de fase no se pueden repetir: {phases}",
    "report.error.phase_unknown": "fase desconocida o aún no disponible: {phase}",
    "report.error.full_phases": "varias fases solo admiten detail summary (full: una fase o ítems)",
    "report.error.phase_block": "un bloque de una fase necesita varias fases en la petición",
    "report.error.summary_required": (
        "el informe necesita un bloque de resumen ejecutivo (tipo executive_summary en "
        "free_blocks) con valoración general, hallazgos principales, recomendaciones y "
        "cierre"
    ),
    "report.error.summary_once": "un informe tiene un solo bloque de resumen ejecutivo",
    "report.error.summary_placed": "el resumen ejecutivo no lleva ítem ni fase",
    "report.error.summary_conclusion": (
        "en un resumen de fase el resumen ejecutivo sustituye a la conclusión general: "
        "no envíes párrafos libres sin ítem ni fase"
    ),
    "report.error.phase_outside": "el bloque nombra una fase fuera del informe: {phase}",
    "report.error.phase_and_item": "un bloque va a un ítem o a una fase, no a ambos",
    "report.error.not_shown": "el comentario nombra un ítem que el resumen no muestra: {item}",
    "report.warning.missing_comment": "el ítem no tiene comentario del agente: {title}",
    "report.warning.foreign_number": (
        "el comentario del agente contiene un número que no figura en los datos del ítem, "
        "en sus citas, en los recuentos del informe ni en el estado guardado: {number}"
    ),
    "report.warning.foreign_number_free": (
        "el texto del agente contiene un número que no figura en los datos del ítem, en "
        "los recuentos del informe ni en el estado guardado: {number}"
    ),
    "data.credentials.summary": "Resumen: {count} marcadores coinciden con los filtros.",
    "data.credentials.summary_one": "Resumen: 1 marcador coincide con los filtros.",
    "data.credentials.complete": "Cobertura completa.",
    "data.credentials.incomplete": (
        "Cobertura incompleta: {unread} de {total} pares fuente-región no se leyeron por completo."
    ),
    "data.credentials.scope_unverified": (
        "No se verificaron las regiones habilitadas; solo se cuenta el alcance conocido."
    ),
    "data.credentials.ordinals": "Los marcadores guardados iguales se cuentan por ordinal.",
    "data.credentials.filters": (
        "Filtros: región exacta o resource_type (código de fuente indicado abajo), o ambos. "
        "Los filtros solo afectan a los marcadores; la cobertura describe toda la cuenta."
    ),
    "data.credentials.privacy": (
        "La auditoría lee en memoria los valores de parámetros en texto claro (String y "
        "StringList) y no guarda ninguno. Nunca sigue referencias a valores de secretos "
        "administrados ni lee esos valores. Solo se muestran la fuente, el tipo, la longitud "
        "y el recurso, el campo y la ruta estructural validados."
    ),
    "data.credentials.outside": (
        "Fuentes fuera de alcance: plataformas de aplicaciones, etapas de API, definiciones de "
        "orquestación, argumentos de Glue, etiquetas y descripciones."
    ),
    "data.credentials.never": "No se inspeccionan código, archivos estáticos ni capas de imágenes.",
    "data.credentials.read_limits": (
        "Límites: se omiten los valores de más de 16 384 caracteres, los datos de arranque "
        "demasiado grandes y los nombres reservados de SSM que empiezan por aws o ssm después de "
        "la barra inicial (cobertura parcial). No se pueden leer los datos de arranque no "
        "compatibles ni los parámetros NoEcho enmascarados de CloudFormation. No se buscan "
        "codificaciones incrustadas, como el contenido de archivos en base64 en cloud-init."
    ),
    "data.credentials.signals": (
        "Los marcadores sugieren credenciales expuestas, pero no lo prueban (gravedad alta "
        "provisional). Un recuento de cero no demuestra que la configuración esté libre de "
        "credenciales ni que el punto no sea aplicable. Descarte los falsos positivos con un "
        "motivo, sin citar ningún valor."
    ),
    "data.credentials.scope": "Evidencia de regiones habilitadas: {status}.",
    "data.credentials.manager.present": (
        "AWS Secrets Manager está en uso según el inventario guardado. Confirme que esté "
        "aprobado para la carga de trabajo y use referencias administradas en lugar de texto claro."
    ),
    "data.credentials.manager.empty": (
        "AWS Secrets Manager: no se enumeraron secretos administrados. Pregunte cuál es el "
        "gestor aprobado; la evidencia guardada no permite saber si se usa otro."
    ),
    "data.credentials.manager.unknown": (
        "El uso de AWS Secrets Manager no se pudo determinar. Pregunte cuál es el gestor "
        "aprobado y no deduzca su ausencia de una cobertura incompleta."
    ),
    "data.credentials.manager_gaps": "Límites del inventario de AWS Secrets Manager: {counts}.",
    "data.credentials.coverage_summary": (
        "Regiones por fuente: Leídas / Parciales / No leídas. "
        "La evidencia no recopilada incluye capturas antiguas sin marcadores."
    ),
    "data.credentials.by_source": (
        "{code}: {read} / {partial} / {unread}; marcadores coincidentes: {matched}"
    ),
    "data.credentials.gaps": "Límites de cobertura por fuente y región (totales): {counts}.",
    "data.credentials.partial": (
        "Se omitieron: {oversized_values} valores o datos de arranque demasiado grandes; "
        "{reserved_parameter_names} nombres reservados."
    ),
    "data.credentials.review_limits": (
        "Límite de revisión: {cap} marcadores guardados por fuente y región. Solo se muestran "
        "nombres de formato restringido (campos de hasta 64 caracteres, rutas de SSM de hasta "
        "255); se ocultan los nombres que parecen tokens."
    ),
    "data.credentials.markers_omitted": (
        "{count} marcadores omitidos por superar el límite de revisión de {cap} "
        "por fuente y región."
    ),
    "data.credentials.marker_omitted": (
        "1 marcador omitido por superar el límite de revisión de {cap} por fuente y región."
    ),
    "data.credentials.key_repair": (
        "7.7: Repare el archivo de clave .credential-marker-key para proponer hallazgos de "
        "credenciales. Si ya hay propuestas, restaure la clave original."
    ),
    "data.credentials.key_lost": (
        "7.7: Las decisiones no son estables tras perder la clave. Se suspenden las propuestas "
        "de credenciales; restaure el archivo original .credential-marker-key. No se creó otro."
    ),
    "data.credentials.details": "Vista previa abajo. Detalle citado en las páginas 2–{total}.",
    "data.credentials.coverage": "Cobertura | {source} | {region} | {status}",
    "data.credentials.marker": (
        "Marcador | {location} | {kind} | {length} caracteres | "
        "Recurso: {resource} | Campo: {field} | Ruta: {path}"
    ),
    "data.credentials.marker_preview": ("Marcador | {location} | {kind} | {length} caracteres"),
    "data.credentials.location_unavailable": "[no disponible]",
    "data.credentials.finding_title": "Credencial en texto claro en la configuración (marcador)",
    "data.credentials.finding_description": (
        "Gravedad alta provisional: verifique este marcador sin compartir ningún valor. "
        "Si es un falso positivo, descarte la propuesta con un motivo."
    ),
    "data.credentials.withheld": "Revisión de marcadores oculta por motivos de privacidad.",
    "data.credentials.unavailable": "Marcadores no disponibles; se desconoce la cobertura.",
    "data.credentials.source.lambda": "Variables de entorno de Lambda",
    "data.credentials.source.ec2_instance": "Datos de arranque de instancias EC2",
    "data.credentials.source.ec2_template": "Datos de arranque de plantillas de lanzamiento EC2",
    "data.credentials.source.ecs": "Variables de definiciones de tareas de ECS",
    "data.credentials.source.batch": "Variables y parámetros de definiciones de trabajos de Batch",
    "data.credentials.source.codebuild": "Variables en texto claro de CodeBuild",
    "data.credentials.source.cloudformation": "Parámetros de pilas de CloudFormation",
    "data.credentials.source.ssm": "Parámetros en texto claro de SSM",
    "data.credentials.source.regions": "Inventario de regiones habilitadas",
    "data.credentials.source.secretsmanager": "Inventario de AWS Secrets Manager",
    "data.credentials.kind.AWS access key ID": "ID de clave de acceso de AWS",
    "data.credentials.kind.AWS secret access key": "Clave de acceso secreta de AWS",
    "data.credentials.kind.AWS session token": "Token de sesión de AWS",
    "data.credentials.kind.Anthropic API key": "Clave de API de Anthropic",
    "data.credentials.kind.GitHub token": "Token de GitHub",
    "data.credentials.kind.GitLab token": "Token de GitLab",
    "data.credentials.kind.Google API key": "Clave de API de Google",
    "data.credentials.kind.JWT": "JWT",
    "data.credentials.kind.PEM private key": "Clave privada PEM",
    "data.credentials.kind.Slack token": "Token de Slack",
    "data.credentials.kind.Stripe key": "Clave de Stripe",
    "data.credentials.kind.URL userinfo": "Credencial de usuario en URL",
    "data.credentials.kind.authorization value": "Valor de autorización",
    "data.credentials.kind.bearer token": "Token de portador",
    "data.credentials.kind.credential-like field": "Campo que parece contener una credencial",
    "data.credentials.kind.high-randomness string": "Cadena de alta aleatoriedad",
    "data.credentials.kind.long base64 token": "Token largo en base64",
    "data.credentials.kind.secret field": "Campo de secreto",
    "data.credentials.kind.session token": "Token de sesión",
    "data.secrets.summary": (
        "Resumen: {secrets} secretos; {parameters} parámetros ({plain} de texto, "
        "{secure} SecureString)."
    ),
    "data.secrets.signals": (
        "Propuestas de severidad provisional (número de secretos): políticas abiertas {public}; "
        "cuentas externas por confirmar {external}; rotación desactivada o vencida {rotation}."
    ),
    "data.secrets.filters": (
        "Filtros: región exacta, resource_type (secret o parameter), resources (nombre, ID "
        "mostrado, ARN o referencia KMS). Los límites no se filtran."
    ),
    "data.secrets.privacy": (
        "Límites: la evidencia antigua puede contener texto que este punto no muestra. Este punto "
        "no muestra valores de parámetros; nunca se leen valores de secretos. El tipo de parámetro "
        "no indica sensibilidad."
    ),
    "data.secrets.access_limit": (
        "Las políticas muestran declaraciones, no acceso efectivo. Revise las condiciones y "
        "confirme las cuentas nombradas; la evidencia de la organización solo acredita su cuenta "
        "de administración. Las claves son contexto, no hallazgos."
    ),
    "data.secrets.rotation_limit": (
        "La rotación se evalúa a fecha de captura. Las fechas ausentes y las programaciones no "
        "compatibles se consideran desconocidas. No se evalúa la rotación de réplicas, secretos "
        "administrados por servicios ni pendientes de eliminación. El ARN de una función no "
        "prueba su ejecución."
    ),
    "data.secrets.usage_limit": (
        "Un acceso registrado hace 90 días o más es una señal para revisar, no prueba de desuso. "
        "Una fecha ausente no implica que nunca se accedió."
    ),
    "data.secrets.scope": "Cobertura de regiones habilitadas: {status}.",
    "data.secrets.gaps": "Límites para {key}: {counts}.",
    "data.secrets.unknowns": (
        "Límites (secretos): rotación sin evaluar {rotation}, función no visible con rotación "
        "activa {functions}, clave desconocida {keys}, fecha de acceso desconocida {accesses}, "
        "alcance de política incierto {policies}."
    ),
    "data.secrets.not_applicable": (
        "Propuesta de no aplicabilidad: los listados regionales verificados no contienen secretos "
        "ni parámetros."
    ),
    "data.secrets.no_rows": "No hay secretos ni parámetros que coincidan en la evidencia guardada.",
    "data.secrets.details": "Vista previa abajo. Detalles citados en las páginas 2–{total}.",
    "data.secrets.coverage": "Cobertura de evidencia | {key} | {region} | {status}",
    "data.secrets.secret": (
        "Secreto | {region} | {name} | Rotación: {rotation} ({age}); intervalo {interval}; "
        "última rotación {last} | KMS: {key} | Último acceso: {access} ({usage})"
    ),
    "data.secrets.function": "Función de rotación | {region} | {name} | {function}",
    "data.secrets.function_missing": "DescribeSecret no devolvió un ARN",
    "data.secrets.policy": (
        "Política de recurso | {region} | {name} | {status} | Abierta: {public} | "
        "Cuentas externas por confirmar: {external} | {review}"
    ),
    "data.secrets.external_account": "Cuenta externa por confirmar | {region} | {name} | {account}",
    "data.secrets.declaration": (
        "Declaración | {region} | {name} | N.º {statement} | {effect} | {field}: {value}"
    ),
    "data.secrets.detail_status": "Cobertura del detalle | {region} | {name} | {status}",
    "data.secrets.parameter": "Parámetro | {region} | {name} | {kind} | KMS: {key}",
    "data.secrets.type.String": "String (texto sin cifrar)",
    "data.secrets.type.StringList": "StringList (texto sin cifrar)",
    "data.secrets.type.SecureString": "SecureString (cifrado)",
    "data.secrets.type.unknown": "Tipo desconocido",
    "data.secrets.age.not_checked": "no evaluada para este secreto",
    "data.secrets.age.unknown": "vigencia desconocida",
    "data.secrets.age.current": "dentro del intervalo",
    "data.secrets.age.overdue": "vencida",
    "data.secrets.age.off": "sin configurar",
    "data.secrets.on": "habilitada",
    "data.secrets.off": "desactivada",
    "data.secrets.unknown": "desconocido",
    "data.secrets.default_key": "Predeterminada administrada por AWS",
    "data.secrets.key_default": "{key} (predeterminada administrada por AWS)",
    "data.secrets.key_external": "{key} (clave de la cuenta externa {account}; solo configuración)",
    "data.secrets.days": "{days} días",
    "data.secrets.unused": "sin acceso reciente",
    "data.secrets.recent": "acceso reciente registrado",
    "data.secrets.absent": "Ausencia confirmada",
    "data.secrets.not_found": "Secreto no encontrado durante la captura",
    "data.secrets.pending_deletion": "Recopilación bloqueada por eliminación pendiente",
    "data.secrets.parse_error": "Documento de política no válido",
    "data.secrets.shown": "declarada",
    "data.secrets.not_shown": "no demostrada",
    "data.secrets.manual": "requiere revisión manual",
    "data.secrets.effect.Allow": "Permitir",
    "data.secrets.effect.Deny": "Denegar",
    "data.secrets.selector.Principal": "Principal",
    "data.secrets.selector.NotPrincipal": "Principal excluido",
    "data.secrets.selector.Action": "Acción",
    "data.secrets.selector.NotAction": "Acción excluida",
    "data.secrets.finding.public.title": "Política de secreto abierta a cualquier principal",
    "data.secrets.finding.public.description": (
        "La política guardada declara un permiso abierto sobre este secreto. Esto no demuestra "
        "acceso efectivo. La severidad es provisional."
    ),
    "data.secrets.finding.external.title": "Secreto compartido con cuenta externa por verificar",
    "data.secrets.finding.external.description": (
        "La política guardada declara acceso para la cuenta {account}, sin relación conocida en "
        "la evidencia. Confirme la relación antes de aceptar esta propuesta provisional."
    ),
    "data.secrets.finding.rotation.title": "Rotación de secretos desactivada o vencida",
    "data.secrets.finding.rotation.description": (
        "Al capturar la evidencia, la rotación estaba desactivada o no había ocurrido dentro del "
        "intervalo configurado para este secreto. La severidad es provisional."
    ),
    "data.secrets.withheld": "Revisión de secretos omitida por el control de privacidad.",
    "data.secrets.unavailable": "Metadatos de secretos no disponibles; se desconoce la cobertura.",
    "data.routes.summary": (
        "Resumen: {stores} almacenes; {signals} señales; {identities} identidades de IAM."
    ),
    "data.routes.counts": (
        "Señales: directa (direct)={direct}; administrativa "
        "(administrative)={administrative}; indirecta (indirect)={indirect}."
    ),
    "data.routes.filters": (
        "Filtros exactos: resources (identificadores guardados), identity (nombre, tipo/nombre, "
        "ARN o principal), route (direct, administrative, indirect), region, resource_type."
    ),
    "data.routes.scope": (
        "Alcance: todos los almacenes inventariados; no hay declaraciones afirmativas. "
        "Los indicios y el texto libre no seleccionan almacenes."
    ),
    "data.routes.sensitive_scope": (
        "Alcance: solo almacenes declarados sensibles (con coincidencia={count}; "
        "sin coincidencia={unmatched}). Solo se incluyen declaraciones estructuradas afirmativas; "
        "no se incluyen las negativas ni las que están sin resolver."
    ),
    "data.routes.signal_limit": (
        "Límites: una ruta es una señal declarada y no demuestra acceso efectivo. Que no haya "
        "señales no demuestra que nadie pueda leer o descifrar. Los comodines y principales "
        "de cuenta no se expanden a identidades."
    ),
    "data.routes.selector_limit": (
        "5.10: solo se cotejan selectores positivos; no se resuelven NotAction, NotResource, "
        "NotPrincipal ni variables. Condiciones, Deny, confianza, límites de permisos, SCP, "
        "políticas de sesión y otras capas no se combinan en una decisión de acceso."
    ),
    "data.routes.store_limit": (
        "El repertorio de 5.10 cubre S3, DynamoDB y la API de datos de RDS. No se evalúan inicios "
        "de sesión en bases de datos, ACL, puntos de acceso ni otras lecturas. Las claves, los "
        "secretos y los parámetros no son almacenes (7.3, 7.4, 7.6)."
    ),
    "data.routes.key_limit": (
        "El descifrado cruza referencias locales explícitas a KMS y alias guardados, sin inferir "
        "claves predeterminadas, externas, históricas o por objeto ni su uso por el servicio."
    ),
    "data.routes.workload_limit": (
        "6.4: cruza permisos observados con el rol de la aplicación. Límites de permisos, SCP, "
        "contexto de solicitud y PassRole pueden limitar la cobertura. No se infieren roles del "
        "agente de ECS, servicios ni despliegues desde ECR, ni se prueban sesiones o ejecución."
    ),
    "data.routes.catalog": (
        "Repertorio mínimo de administración ({path}): {actions}. "
        "Cero señales administrativas no demuestra que no existan. "
        "No se atribuyen a buckets las acciones sobre puntos de acceso."
    ),
    "data.routes.gaps": "Carencias de evidencia (cobertura desconocida o parcial): {counts}.",
    "data.routes.gap_groups": (
        "Carencias: inventario={inventory}; IAM={iam}; referencias a claves={keys}; "
        "políticas/concesiones={policies}."
    ),
    "data.routes.bucket_limit": (
        "Inventario de buckets: ubicaciones desconocidas={unknown}; solo en ubicaciones={mismatch}."
    ),
    "data.routes.workload_coverage": "Carencias de evidencia de cargas de 6.4: {counts}.",
    "data.routes.workload_gaps": "Límites de 6.4 observados: {limits}.",
    "data.routes.workload_gap_detail": "Límite de 6.4 | {description} | {count}",
    "data.routes.limit.boundaries": "Límites de permisos",
    "data.routes.limit.scps": "SCP",
    "data.routes.limit.identity": "asignaciones o decisiones de IAM",
    "data.routes.limit.passrole": "asociaciones de roles o PassRole",
    "data.routes.limit.repositories": "políticas de repositorios",
    "data.routes.limit.request": "contexto de solicitud o selectores",
    "data.routes.limit.workload": "destinos, asociaciones o documentos de carga de trabajo",
    "data.routes.store": "Almacén | {kind} | {region} | {resource} | {count} señales coincidentes",
    "data.routes.row": (
        "Señal declarada | {kind} | {region} | {resource} | {route} | {identity} | "
        "{action} | {target} | {declaration}"
    ),
    "data.routes.assigned": "Política asignada",
    "data.routes.resource_policy": "Política de recurso",
    "data.routes.grant": "Concesión de KMS",
    "data.routes.workload": "Permiso de cambio de carga de trabajo",
    "data.routes.statement": "Declaración {number}",
    "data.routes.guarded": "Condición o restricción declarada; no evaluada",
    "data.routes.selector.objects": "Alcance de objetos, no una concesión sobre el bucket",
    "data.routes.selector.object_subset": "Alcance de objeto o prefijo; vea la política citada",
    "data.routes.selector.index_subset": "Alcance de índice; consulte la política citada",
    "data.routes.account_delegation": "Delegación a IAM, no una concesión a identidades concretas",
    "data.routes.via": "A través de {workload} | {role} | {action}",
    "data.routes.admin": "Declaraciones administrativas",
    "data.routes.coverage": "Carencia de evidencia | {key} | {region} | {status}",
    "data.routes.status.unavailable": "No disponible",
    "data.routes.status.external_key": "Clave externa no cruzada",
    "data.routes.status.outside confirmed regions": "Fuera de las regiones confirmadas",
    "data.routes.status.missing": "Falta evidencia",
    "data.routes.status.denied": "Acceso denegado",
    "data.routes.status.not readable from the audited account": "No legible desde la cuenta",
    "data.routes.status.unreadable": "No legible",
    "data.routes.status.absent": "Ausente",
    "data.routes.status.not_found": "No encontrada",
    "data.routes.status.parse_error": "Política no legible",
    "data.routes.status.pending_deletion": "Pendiente de eliminación",
    "data.routes.status.unsupported": "No compatible",
    "data.routes.status.region_disabled": "Región deshabilitada",
    "data.routes.details": "Páginas 2–{total}: almacenes y rutas coincidentes, y límites.",
    "data.routes.not_applicable": (
        "Propuesta de no aplicabilidad: inventario verificado sin almacenes de los tipos cubiertos."
    ),
    "data.routes.page_start": "Página fuera de rango; la numeración empieza en 1.",
    "data.routes.filter_only": "El filtro route solo es compatible con el punto 7.5.",
    "data.routes.withheld": "El control de privacidad ha retenido las rutas de acceso.",
    "data.routes.unavailable": "Evidencia guardada no disponible; la cobertura se desconoce.",
    "data.objective": (
        "Localizar los almacenes de datos de la cuenta y revisar cómo se protegen los datos y "
        "las credenciales, cómo se accede a ellos y cómo se recuperan."
    ),
    "data.milestone": (
        "Inventariar los almacenes y pedir al cliente que confirme la sensibilidad y la "
        "retención de la aplicación. Documentar la protección, el acceso, la recuperación "
        "y los límites de visibilidad."
    ),
    "data.limits": (
        "Alcance: esta fase no lee el contenido de objetos, filas de bases de datos ni valores "
        "de secretos. Consulte 2.6 y 2.9 para la exposición pública, las fases 4 y 5 para los "
        "permisos y la fase 9 para el registro de accesos. La falta de evidencia es un límite, "
        "no un resultado limpio."
        " El estado de la cobertura regional habilitada compara el inventario guardado con "
        "el alcance regional de la captura completa; no verifica cada lectura."
    ),
    "data.inventory.summary": (
        "Resumen: {count} almacenes inventariados coinciden. El recuento refleja la evidencia "
        "guardada."
    ),
    "data.inventory.by_type": "Por tipo (códigos de filtro): {counts}",
    "data.sharing.summary": (
        "Resumen: {routes} vías, {resources} recursos y {accounts} cuentas externas en las filas "
        "guardadas que coinciden."
    ),
    "data.sharing.iam_trust_counts": (
        "El recuento de 7.11 solo abarca recursos compartidos, no confianza IAM. Los puntos "
        "4.2, 4.7, 4.8, 4.10 y 5.5–5.6 cubren la confianza de roles: {total} cuentas "
        "distintas nombradas en confianza entre cuentas, incluidas {management} cuentas de "
        "gestión verificadas de la organización (confianza interna, no terceros). No se "
        "verificó la pertenencia de las demás. La confianza no demuestra acceso efectivo."
    ),
    "data.sharing.iam_trust_unavailable": (
        "El recuento de 7.11 solo abarca recursos compartidos; la confianza IAM corresponde "
        "a 4.2, 4.7, 4.8, 4.10 y 5.5–5.6. No hay un recuento verificado de confianza IAM."
    ),
    "data.sharing.filters": (
        "Filtros: región exacta, resource_type (código del tipo), resources (identificador o ARN) "
        "e identity (ID de cuenta o principal identificado)."
    ),
    "data.sharing.public": "Exposición pública: consulte la fase 2, apartados 2.6 y 2.9.",
    "data.sharing.limits": (
        "Estas vías no demuestran acceso efectivo. No se evalúan condiciones, denegaciones ni "
        "selectores negados, de organizaciones o de principales con comodines. No se deducen "
        "cuentas sin identificar. Las capturas antiguas pueden carecer de evidencia. "
        "No se identifican las demás cuentas de la organización. "
        "No se evalúa el alcance de rutas, prefijos ni índices de los recursos, por lo que "
        "una vía mostrada puede parecer más amplia de lo que declara la política."
    ),
    "data.sharing.out_of_scope": (
        "Las políticas de puntos de acceso se vinculan a buckets si consta su titularidad. "
        "La cobertura de Access Analyzer depende de su zona de confianza y de los analizadores "
        "activos. No se revisan de forma independiente otros tipos de recursos, las cuentas "
        "asociadas a las ACL, las AMI compartidas con organizaciones ni las políticas de bóvedas "
        "de copias de seguridad."
    ),
    "data.sharing.findings": (
        "Confirme con el cliente la relación y la finalidad. Solo las claves o los secretos sin "
        "relación conocida pueden dar lugar a hallazgos provisionales de gravedad media; los de "
        "políticas de claves se registran en 7.4."
    ),
    "data.sharing.kinds": "Por tipo (códigos de filtro): {counts}.",
    "data.sharing.scope": "Límite: no se verificó todo el alcance regional habilitado.",
    "data.sharing.destination_unknown": (
        "Límite: no se verificó la cuenta propietaria del destino para {count} reglas de "
        "replicación activas."
    ),
    "data.sharing.gaps": "Límites de cobertura por estado (capturas): {counts}.",
    "data.sharing.affected": "Fuentes afectadas (capturas): {keys}.",
    "data.sharing.not_applicable": (
        "Se propone no aplicable solo para las fuentes revisadas: no se hallaron recursos en "
        "ellas. Esto no abarca volúmenes EBS, bases de datos RDS, sistemas de archivos EFS, "
        "repositorios ECR, colas SQS, temas SNS, parámetros SSM ni bóvedas de AWS Backup."
    ),
    "data.sharing.zero_routes": (
        "Que no se muestren vías no demuestra que no se compartan recursos."
    ),
    "data.sharing.deny_withheld": (
        "No se propuso un hallazgo por esta política porque contiene declaraciones Deny"
    ),
    "data.sharing.row": (
        "Ruta | {region} | {kind} | {resource} | cuenta externa: {account} | {route} | "
        "{relationship}"
    ),
    "data.sharing.details": (
        "Detalles: las páginas 2–{total} muestran todas las vías coincidentes y la cobertura "
        "guardada."
    ),
    "data.sharing.coverage": "Cobertura | {key} | {region} | {status}",
    "data.sharing.principal": "Principal: {value}",
    "data.sharing.target": "Destino: {value}",
    "data.sharing.bucket": "Bucket asociado: {value}",
    "data.sharing.known": "cuenta de administración de la organización conocida",
    "data.sharing.confirm": "confirmar la relación",
    "data.sharing.snapshot_permission": "permiso para crear un volumen desde la instantánea",
    "data.sharing.image_permission": "permiso para iniciar instancias desde la imagen",
    "data.sharing.restore_permission": "permiso para restaurar la instantánea",
    "data.sharing.resource_policy": "declaración en la política del recurso",
    "data.sharing.key_policy": "declaración en la política de la clave",
    "data.sharing.access_point_policy": "declaración en la política del punto de acceso",
    "data.sharing.replication": "regla de replicación de bucket habilitada",
    "data.sharing.analyzer": "señal activa de Access Analyzer",
    "data.sharing.finding_title": "Claves o secretos compartidos con cuentas externas",
    "data.sharing.finding_description": (
        "La evidencia guardada identifica cuentas externas sin una relación verificada: "
        "{resources}. Confirme la relación y la finalidad con el cliente. Gravedad provisional."
    ),
    "data.sharing.withheld": "La revisión de uso compartido se omitió por privacidad.",
    "data.sharing.unavailable": "No hay evidencia de uso compartido; la cobertura se desconoce.",
    "data.key_policies.summary": (
        "Resumen: {keys} claves; {policies} filas de política y principal; {grants} concesiones; "
        "{overlaps} coincidencias exactas de funciones; {stale} filas posiblemente obsoletas."
    ),
    "data.key_policies.filters": (
        "Filtros: región exacta; resources (ID o ARN de clave); identity (identificador "
        "del principal o ID de cuenta externa); resource_type (policy o grant)."
    ),
    "data.key_policies.declarations": (
        "Límites: son declaraciones, no acceso efectivo. Solo se comparan funciones de "
        "principales identificados e idénticos; no se expanden roles, delegaciones de cuenta "
        "ni comodines de principal. Revise IAM, condiciones, exclusiones y posibles conflictos "
        "con Deny. Los patrones de acción se muestran como acciones conocidas de KMS que "
        "coinciden. Los ID locales ausentes en IAM pueden estar obsoletos, no necesariamente "
        "eliminados. Confirme los propietarios y las restricciones de concesiones con el cliente."
    ),
    "data.key_policies.legacy": (
        "Límites: la evidencia antigua puede contener texto que esta revisión no muestra. "
        "Se omiten el texto de políticas, los valores de condiciones y el contenido de las "
        "restricciones de concesiones. Una lectura parcial o ausente no demuestra ausencia; "
        "el formato antiguo no permite verificar la forma de cada página."
    ),
    "data.key_policies.findings": (
        "Solo se proponen hallazgos provisionales para políticas abiertas a cualquier "
        "principal y acceso compartido con cuentas externas sin una relación documentada. "
        "Confirme las relaciones externas; aquí la evidencia de la organización solo identifica "
        "su cuenta de administración."
    ),
    "data.key_policies.scope": "Estado de la cobertura regional habilitada: {status}.",
    "data.key_policies.gaps": "Límites para {key} (recuento de capturas): {counts}.",
    "data.key_policies.key_gaps": "Límites en lecturas por clave: {counts}.",
    "data.key_policies.not_applicable": (
        "Propuesta de no aplicabilidad: ausencia verificada de claves KMS en toda la cuenta."
    ),
    "data.key_policies.coverage": "Cobertura de evidencia | {key} | {region} | {status}",
    "data.key_policies.details": (
        "Detalles: las páginas 2–{total} muestran todas las filas coincidentes y la cobertura."
    ),
    "data.key_policies.key": (
        "Clave | {region} | {key} | Estado: {state} | Políticas: {policies} | "
        "Concesiones: {grants} | {separation}{imported}"
    ),
    "data.key_policies.policy": (
        "Política | {region} | {key} | Política {policy}, declaración {statement}: {effect} | "
        "{principal_selector}: {principal} | {action_selector}: {actions}"
    ),
    "data.key_policies.grant": "Concesión | {region} | {key} | {grant} | {principal} | {actions}",
    "data.key_policies.overlap": "Coincidencia exacta de funciones observada",
    "data.key_policies.no_overlap": "Sin coincidencia exacta en estas filas",
    "data.key_policies.overlap_row": "Funciones combinadas | {key} | {principal}",
    "data.key_policies.retiring": "Principal que puede retirar la concesión: {value}",
    "data.key_policies.issuing": "Cuenta emisora: {value}",
    "data.key_policies.date": "Fecha de creación: {value}",
    "data.key_policies.constraints": "Tipos de restricción: {value}",
    "data.key_policies.constraints_present": "restricciones registradas",
    "data.key_policies.imported": " | Revisar material importado",
    "data.key_policies.admin": "administración declarada",
    "data.key_policies.use": "uso declarado de la clave",
    "data.key_policies.destructive": "revisar permisos destructivos",
    "data.key_policies.imported_delete": "revisar la eliminación de material importado",
    "data.key_policies.unrestricted_admin": "revisar administración sin condiciones",
    "data.key_policies.sensitive": "revisar operaciones sensibles",
    "data.key_policies.unconstrained": "revisar delegación de concesiones sin restricciones",
    "data.key_policies.check_delegation": "revisar delegación aunque tenga restricciones",
    "data.key_policies.account_delegation": (
        "delegación a la cuenta local; no es una identidad individual"
    ),
    "data.key_policies.wildcard_review": "declaración con comodín pendiente de revisión",
    "data.key_policies.open": "declaración abierta con comodín",
    "data.key_policies.external_account": "cuenta externa; confirmar relación",
    "data.key_policies.management_account": (
        "cuenta de administración de la organización; confirmar el uso compartido previsto"
    ),
    "data.key_policies.different_partition": "otra partición; confirmar selector",
    "data.key_policies.identity_unknown": "identidad local no verificada",
    "data.key_policies.identity_saved": "identidad local guardada",
    "data.key_policies.possibly_stale": "posiblemente obsoleto; no figura en IAM local guardado",
    "data.key_policies.transport_only": "solo hay una condición de transporte",
    "data.key_policies.conditional": "hay una condición; efecto indeterminado",
    "data.key_policies.malformed": "condición no válida",
    "data.key_policies.selector_gap": "selector o campos sin revisar por completo",
    "data.key_policies.unknown": "Desconocido",
    "data.key_policies.parse_error": "No se pudo interpretar la política",
    "data.key_policies.not_found": "No se encontró durante la recopilación",
    "data.key_policies.open_title": "Políticas de claves KMS abiertas a cualquier principal",
    "data.key_policies.open_description": (
        "Crítico provisional: una declaración Allow guardada designa a cualquier principal "
        "para estas claves, sin una restricción de principal observada ni un Deny que pueda "
        "afectar a al menos una acción: {keys}. No es una prueba de acceso efectivo."
    ),
    "data.key_policies.external_title": "Claves KMS compartidas con cuentas externas",
    "data.key_policies.external_description": (
        "Medio provisional: las políticas o concesiones guardadas nombran cuentas cuya "
        "relación no se verifica en la evidencia: {keys}. Confirme la relación y la intención "
        "con el cliente antes de aceptar el hallazgo."
    ),
    "data.key_policies.withheld": "Revisión de políticas omitida por el control de privacidad.",
    "data.key_policies.unavailable": "Evidencia de políticas no disponible; cobertura desconocida.",
    "data.keys.summary": (
        "Resumen: {keys} claves, {aliases} alias, {dependencies} referencias configuradas."
    ),
    "data.keys.counts": (
        "Deshabilitadas: {disabled}; pendientes de eliminación: {pending}; claves en regiones con "
        "solo recursos predeterminados: {empty}; rotación automática desactivada: {rotation} "
        "(media, revisión provisional); referencias a claves deshabilitadas o pendientes de "
        "eliminación: {affected}; externas: {external}."
    ),
    "data.keys.filters": (
        "Filtros: región exacta de la clave (la del almacén para referencias simples sin "
        "resolver), ID, ARN o alias (resources) y tipo de dependencia (resource_type: s3_bucket, "
        "dynamodb_table, sqs_queue, sns_topic, secret)."
    ),
    "data.keys.outside": (
        "Límites: no se revisa la configuración de dependencias de RDS, EBS, EFS ni AWS Backup "
        "ni la de otros servicios no recopilados."
    ),
    "data.keys.references_limit": (
        "Las referencias proceden de la configuración guardada y no demuestran el uso de una "
        "clave. No se infieren claves predeterminadas, históricas ni de objetos. Los ID y alias "
        "simples se buscan en la cuenta y región del almacén con los alias guardados; no se "
        "inspeccionan claves externas."
    ),
    "data.keys.usage_limit": (
        "Una región sin recursos no predeterminados en el inventario regional guardado es una "
        "pista, no una prueba de que la clave o la región no se usen."
    ),
    "data.keys.rotation_limit": (
        "Solo se evalúa la rotación automática de las claves simétricas AWS_KMS habilitadas "
        "y administradas por el cliente. No se revisan las demás; las lecturas ausentes o "
        "fallidas quedan como desconocidas. No se evalúa el historial de rotación manual."
    ),
    "data.keys.scope": "Estado de la cobertura regional habilitada: {status}.",
    "data.keys.unresolved_limit": (
        "Límites: no se pudieron resolver {count} referencias a claves locales."
    ),
    "data.keys.usage_gap": (
        "Límites: se desconoce la actividad regional en {count} regiones del inventario guardado."
    ),
    "data.keys.gaps": "Límites para {key} (recuento de regiones): {counts}.",
    "data.keys.details": (
        "Detalles en las páginas 2–{total}: claves, alias, dependencias, actividad regional y "
        "cobertura de evidencia."
    ),
    "data.keys.not_applicable": (
        "Propuesta de no aplicabilidad: el inventario verificado de claves está vacío en las "
        "regiones habilitadas; consulte la cobertura de las lecturas guardadas."
    ),
    "data.keys.key": (
        "Clave | {region} | {arn} | Alias: {alias} | Estado: {state} | Administración: "
        "{manager} | Origen: {origin} | Rotación: {rotation} | {usage}"
    ),
    "data.keys.alias": "Alias | {region} | {name} | Destino: {target}",
    "data.keys.no_alias": "Ninguno guardado",
    "data.keys.more_aliases": " (+{count}; consulte las filas de alias)",
    "data.keys.no_target": "Sin destino guardado",
    "data.keys.dependency": "Dependencia | {kind} | {region} | {resource} | {reference} | {result}",
    "data.keys.resolved": "{arn} ({state})",
    "data.keys.external": "Clave externa; estado desconocido",
    "data.keys.unresolved": "Sin resolver; estado desconocido",
    "data.keys.usage_row": "Actividad regional | {region} | {status}",
    "data.keys.usage_observed": "Recursos observados",
    "data.keys.usage_empty": "Sin recursos no predeterminados en el inventario regional guardado",
    "data.keys.usage_unknown": "Actividad regional desconocida",
    "data.keys.coverage": "Cobertura de evidencia | {key} | {region} | {status}",
    "data.keys.unknown": "Desconocida",
    "data.keys.not_checked": "No evaluada",
    "data.keys.on": "Habilitada",
    "data.keys.off": "Desactivada",
    "data.keys.period": " ({days} días)",
    "data.keys.AWS": "Administrada por AWS",
    "data.keys.CUSTOMER": "Administrada por el cliente",
    "data.keys.finding_title": (
        "Claves simétricas administradas por el cliente sin rotación automática"
    ),
    "data.keys.finding_description": (
        "Los metadatos y el estado de rotación guardados muestran que la rotación automática "
        "está desactivada en estas claves habilitadas: {keys}. La gravedad es provisional hasta "
        "la validación en una cuenta de prueba."
    ),
    "data.keys.withheld": "Inventario de claves omitido por el control de privacidad.",
    "data.keys.unavailable": "Inventario de claves guardado no disponible; cobertura desconocida.",
    "data.inventory.by_region": "Por región: {counts}",
    "data.inventory.filters": (
        "Filtros: region (o unknown para ubicaciones de buckets sin verificar), resource_type, "
        "resources; solo coincidencias exactas."
    ),
    "data.inventory.outside": (
        "Límite: el inventario no abarca almacenes analíticos (Redshift), servicios de búsqueda "
        "(OpenSearch), cachés (ElastiCache), flujos (Kinesis), intermediarios de flujos (MSK) "
        "ni bases documentales (DocumentDB) o de grafos (Neptune). Esto no demuestra su ausencia."
    ),
    "data.inventory.pointers": (
        "Consulte 7.3 para claves, 7.6 para secretos y parámetros, 7.9 para copias de seguridad "
        "y 2.6 y 2.9 para exposición pública."
    ),
    "data.inventory.tags": (
        "Límite: no hay etiquetas de clasificación disponibles en este inventario. "
        "Los indicios por nombre no son clasificaciones ni hallazgos."
    ),
    "data.inventory.declare": (
        "Registre en 7.1 una pregunta al cliente sobre la sensibilidad del almacén, indicando "
        "su tipo, identificador y región exactos. Registre la respuesta del cliente con quién "
        "la dio o de qué "
        "comunicación procede. La bitácora la guarda como declaración del auditor, no como "
        "evidencia recopilada."
    ),
    "data.inventory.sensitivity_counts": (
        "Sensibilidad declarada (almacenes coincidentes): {counts}."
    ),
    "data.inventory.sensitivity_limit": (
        "Solo cuentan las respuestas estructuradas con fuente; las respuestas antiguas en "
        "texto libre no cuentan. No tener una declaración no implica que el almacén "
        "no sea sensible."
    ),
    "data.inventory.sensitivity_incomplete": (
        "Límite: no se pudieron leer algunos registros de la bitácora; "
        "las declaraciones de sensibilidad podrían estar incompletas."
    ),
    "data.inventory.sensitivity_ref": " (bitácora #{seq})",
    "data.sensitivity.label": "Sensibilidad declarada: {status}",
    "data.sensitivity.yes": "sí",
    "data.sensitivity.no": "no",
    "data.sensitivity.unresolved": "sin resolver",
    "data.sensitivity.none": "sin declaración",
    "data.inventory.scope": "Cobertura regional de las regiones habilitadas: {status}.",
    "data.enabled_region_coverage": "Estado de la cobertura regional habilitada: {status}.",
    "data.inventory.scope_detail": "Cobertura regional del inventario: {status}.",
    "data.no_derived_facts": "Límite: no se han definido hechos derivados para este apartado.",
    "data.encryption.rest.summary": (
        "Resumen: {count} almacenes | cifrados={on}; sin cifrar={off}; desconocidos={unknown}."
    ),
    "data.encryption.transit.summary": (
        "Resumen: {count} almacenes | exigido={on}; no exigido={off}; desconocido={unknown}."
    ),
    "data.encryption.filters": (
        "Filtros: coincidencia exacta de region (incluida unknown), resource_type (código del "
        "tipo) y resources (identificadores guardados). La cobertura y los límites son de toda "
        "la cuenta."
    ),
    "data.encryption.rest.limits": (
        "S3 y DynamoDB siempre cifran en reposo; la ausencia de configuración no identifica "
        "la clave ni constituye un hallazgo. La configuración describe el almacenamiento, no "
        "los objetos históricos ni el cifrado de la aplicación. Consulte el ciclo de vida de "
        "las claves en 7.3 y los secretos y parámetros en 7.6."
    ),
    "data.encryption.transit.limits": (
        "Límite: solo se evalúan las políticas de acceso directo a buckets S3 y los parámetros "
        "guardados y aplicados de PostgreSQL y de la familia MySQL en RDS. Las denegaciones "
        "parciales o condicionales y los parámetros ausentes, pendientes o contradictorios no "
        "demuestran que se exija el cifrado. Un certificado no demuestra que se exija TLS. No se "
        "prueban conexiones, vías alternativas ni permisos efectivos. No se evalúa el tránsito "
        "de DynamoDB, SQS, SNS, EFS ni EBS."
    ),
    "data.encryption.transit.viewer_limit": (
        "Límite: los ajustes de CloudFront del tramo cliente a borde son independientes del "
        "transporte al almacén; no prueban cifrado de extremo a extremo ni de origen a almacén. "
        "La redirección a HTTPS permite una solicitud HTTP inicial: cifrado significa entrega "
        "por HTTPS, no todas las solicitudes. Si falta la política del visitante, el tramo "
        "no está comprobado aunque exista una versión TLS mínima. Los filtros exactos "
        "region=global y resources=id de distribución se aplican al contexto del visitante; "
        "resource_type de almacén excluye estas filas. Los recuentos reflejan los filtros; "
        "si falta evidencia de CloudFront no se puede afirmar que no haya distribuciones."
    ),
    "data.encryption.transit.viewer_missing": (
        "Límite: falta evidencia de políticas del visitante de CloudFront o está incompleta; "
        "el tramo cliente a borde no está comprobado."
    ),
    "data.encryption.transit.viewer_summary": (
        "Contexto cliente a borde de CloudFront: {count} distribuciones activas; "
        "cifrado={encrypted}; HTTP permitido={plaintext}; no comprobado={unknown}."
    ),
    "data.encryption.transit.viewer_row": (
        "Distribución CloudFront {resource} (global): tramo cliente a borde {leg}; "
        "políticas del visitante (predeterminada y ordenadas): {policies}."
    ),
    "data.encryption.outside": (
        "Fuera del inventario: Redshift, OpenSearch, ElastiCache, Kinesis, MSK, DocumentDB y "
        "Neptune. Consulte 2.6 y 2.9 para la exposición pública."
    ),
    "data.encryption.rest.provisional": (
        "Solo se proponen almacenes con ausencia de cifrado verificada (gravedad alta "
        "provisional); los valores predeterminados regionales de EBS desactivados no constituyen "
        "hallazgos."
    ),
    "data.encryption.transit.provisional": (
        "Solo se proponen configuraciones que de forma verificada no exigen conexiones cifradas "
        "(gravedad media provisional). Esto no demuestra acceso alcanzable en texto claro."
    ),
    "data.encryption.gaps": (
        "Límite: evidencia incompleta ({counts}); fuentes afectadas: {sources}."
    ),
    "data.encryption.unknown": (
        "Límite: {count} almacenes con estado de cifrado desconocido; {regions} buckets con "
        "ubicación desconocida. Los ajustes ausentes, ilegibles o contradictorios no indican "
        "que todo esté en orden."
    ),
    "data.encryption.unknown_keys": (
        "Límite: {count} configuraciones de almacenes o valores regionales tienen una clave "
        "desconocida o no identifican quién la administra."
    ),
    "data.encryption.unknown_certs": (
        "Límite: faltan la autoridad certificadora o su caducidad en {count} filas de bases "
        "de datos."
    ),
    "data.encryption.not_applicable": (
        "Propuesta de no aplicabilidad: ausencia verificada en toda la cuenta de los almacenes "
        "que revisa este punto."
    ),
    "data.encryption.no_rows": "No hay almacenes que coincidan en la evidencia guardada.",
    "data.encryption.coverage": "Cobertura | {source} | {region} | {status}",
    "data.encryption.row": "Almacén | {kind} | {region} | {resource} | {state}",
    "data.encryption.default": "Valor predeterminado regional de EBS | {region} | {state} | {key}",
    "data.encryption.default.on": "habilitado",
    "data.encryption.default.off": "deshabilitado",
    "data.encryption.page_start": "Página fuera de rango; la numeración empieza en 1.",
    "data.encryption.key": "Clave: {key} ({manager})",
    "data.encryption.manager.aws": "KMS administrada por AWS",
    "data.encryption.manager.owned": "propiedad de AWS",
    "data.encryption.manager.s3_provider": (
        "S3 gestionada por el proveedor (ajuste AES256 guardado)"
    ),
    "data.encryption.manager.s3_default": (
        "cifrado predeterminado de S3; sin ajuste de clave guardado"
    ),
    "data.encryption.manager.customer": "KMS administrada por el cliente",
    "data.encryption.manager.unknown": "clave desconocida o sin administrador identificado",
    "data.encryption.certificate": "Autoridad del certificado: {ca}; caducidad: {expiry}",
    "data.encryption.rest.on": "cifrado",
    "data.encryption.rest.off": "sin cifrar",
    "data.encryption.rest.unknown": "desconocido",
    "data.encryption.transit.on": "exigido",
    "data.encryption.transit.off": "no exigido",
    "data.encryption.transit.unknown": "desconocido",
    "data.encryption.rest.finding_title": "Almacenes de datos sin cifrado en reposo",
    "data.encryption.rest.finding_hint": (
        "Gravedad alta provisional: la configuración guardada muestra almacenamiento sin cifrar en:"
    ),
    "data.encryption.transit.finding_title": "Almacenes de datos que no exigen conexiones cifradas",
    "data.encryption.transit.finding_hint": (
        "Gravedad media provisional: los almacenes no exigen conexiones cifradas según la "
        "configuración guardada. Esto no demuestra que un cliente pueda acceder en texto claro:"
    ),
    "data.encryption.withheld": "Evidencia de cifrado omitida por el control de privacidad.",
    "data.encryption.unavailable": (
        "Evidencia de cifrado guardada no disponible; cobertura desconocida."
    ),
    "data.inventory.withheld": "Inventario omitido por el control de privacidad.",
    "data.retention.summary": (
        "Filas de retención: {count} | Por tipo: {counts} | Regiones: {regions}"
    ),
    "data.retention.filters": (
        "Filtros: region, resource_type (código del tipo), resources (identificadores exactos o "
        "referencias de registros mostradas). Consulte los nombres ocultos por privacidad en la "
        "evidencia citada."
    ),
    "data.retention.limits": (
        "Límites: Pregunte al cliente por la retención que depende de la aplicación y las fechas "
        "TTL de cada elemento; la configuración no demuestra que los datos se borren. Los filtros "
        "de S3 pueden cubrir solo parte de un bucket; la caducidad de las versiones actuales y "
        "anteriores es distinta. La retención de copias de RDS y los planes de AWS Backup sin "
        "vincular no establecen la caducidad de los datos primarios. No se verifican destinos de "
        "entrega ni otros sistemas de registros. Los grupos de registros y planes solo muestran "
        "estado; la declaración estructurada de sensibilidad se aplica a los almacenes de 7.1."
    ),
    "data.retention.no_findings": (
        "Sin hallazgos propuestos en la selección; una falta de evidencia no demuestra conformidad."
    ),
    "data.retention.proposals": "Hallazgos propuestos: {count} (gravedad baja, provisional).",
    "data.retention.not_applicable": (
        "Propuesta de no aplicabilidad: ausencia verificada en la cuenta de almacenes revisados "
        "y grupos de registros."
    ),
    "data.retention.no_rows": "No hay filas de retención guardadas que coincidan con la selección.",
    "data.retention.details": "Detalles completos con citas: páginas 2–{total}.",
    "data.retention.withheld": "Configuración de retención retenida por el control de privacidad.",
    "data.retention.unavailable": (
        "Configuración de retención guardada no disponible; la retención es desconocida."
    ),
    "data.retention.finding_title": "Almacén declarado sensible sin caducidad configurada",
    "data.retention.finding_description": (
        "{row}. Pregunte al cliente qué define la retención y el borrado."
    ),
    "data.retention.value.unknown": "Desconocido",
    "data.retention.value.application": "Depende de la aplicación; sin verificar",
    "data.retention.value.days": "{amount} días",
    "data.retention.value.never": "No caduca",
    "data.retention.value.no_lifecycle": "Sin reglas de ciclo de vida de S3 habilitadas",
    "data.retention.value.whole_current": (
        "Caducidad de objetos actuales en S3: regla para todo el bucket"
    ),
    "data.retention.value.filtered_current": (
        "Caducidad de objetos actuales en S3: solo reglas filtradas en la evidencia guardada"
    ),
    "data.retention.value.current_unknown": (
        "No se pudo establecer la caducidad de los objetos actuales en S3"
    ),
    "data.retention.value.rule_enabled": "Habilitada",
    "data.retention.value.rule_disabled": "Deshabilitada",
    "data.retention.value.whole_bucket": "Todo el bucket",
    "data.retention.value.filtered": "Filtrada",
    "data.retention.value.expiry_days": "Objetos actuales: {amount} días",
    "data.retention.value.expiry_date": "Objetos actuales: {amount}",
    "data.retention.value.noncurrent_days": "Versiones anteriores: {amount} días",
    "data.retention.value.retain_versions": (
        "Conserva {amount} de las versiones anteriores más recientes"
    ),
    "data.retention.value.delete_marker": "Limpieza de marcadores de borrado caducados",
    "data.retention.value.ttl_enabled": "TTL habilitado; la fecha se define en cada elemento",
    "data.retention.value.ttl_disabled": "TTL deshabilitado",
    "data.retention.value.ttl_enabling": "TTL en proceso de habilitación",
    "data.retention.value.ttl_disabling": "TTL en proceso de deshabilitación",
    "data.retention.value.sqs_seconds": "Retención de mensajes: {amount} segundos",
    "data.retention.value.sns_days": "Retención del archivo FIFO: {amount} días",
    "data.retention.value.sns_standard": "Tema estándar; sin archivo FIFO",
    "data.retention.value.sns_disabled": "Archivo FIFO sin configurar",
    "data.trails.summary": (
        "Trayectorias: {count} | Multirregión: {multi} | Registrando: {logging} | "
        "Detenidas: {stopped} | Organización (aparte): {organization} | Regiones: "
        "{regions}"
    ),
    "data.trails.exclusions_summary": (
        "Trayectorias: {count} | Con eventos de gestión: {management} | Fuentes de "
        "gestión excluidas: {excluded} | Familias de eventos de datos: {families}"
    ),
    "data.trails.statement": (
        "Solo configuración: los errores de entrega no se guardan, así que una "
        "trayectoria con fallos no se detecta aquí. No se leyeron eventos de registro."
    ),
    "data.trails.exclusions_statement": (
        "Solo configuración: no verificado con datos. Esta página muestra los selectores "
        "guardados de cada trayectoria, no los eventos registrados."
    ),
    "data.trails.filters": (
        "Filtros: región (región de origen exacta) y resources (nombre exacto de la "
        "trayectoria). Los nombres de bucket nunca se muestran: solo se clasifican."
    ),
    "data.trails.classes": (
        "Clases de destino: bucket propio (presente en el inventario de buckets guardado) "
        "o fuera del inventario (otra cuenta o no legible). No se busca el propietario "
        "del bucket."
    ),
    "data.trails.limits": (
        "Límites: los errores de entrega no se guardan. La evidencia de trayectorias "
        "ausente, fallida o heredada se muestra como límite, nunca como limpia. Fuentes y "
        "familias como se guardaron en la captura."
    ),
    "data.trails.gap": (
        "Límite: {evidence} en {region} está {status}; las trayectorias allí son desconocidas."
    ),
    "data.trails.read_write_unknown": "desconocido",
    "data.protection.unreadable": (
        "Trayectorias cuyo bucket no es legible: {count}; su protección es desconocida, "
        "nunca limpia."
    ),
    "data.retention_trails.gap": (
        "Límite: {evidence} en {region} está {status}; la retención que cubre es desconocida."
    ),
    "data.retention_trails.flow_row": (
        "Flow logs hacia el log group {group} en {region}: retención {value}. "
        "Vinculados al ítem 7.10."
    ),
    "data.trails.inventory_gap": (
        "Límite: el inventario de buckets no es legible; las clases de destino son desconocidas."
    ),
    "data.trails.proposals": "Hallazgos propuestos: {count} (alto, provisional).",
    "data.trails.no_findings": "Sin hallazgos propuestos.",
    "data.trails.incomplete": (
        "No se proponen hallazgos: la evidencia de trayectorias está incompleta en al "
        "menos una región."
    ),
    "data.trails.details": "Detalles citados completos: páginas 2–{total}.",
    "data.trails.apart": "Trayectorias de organización (listadas aparte)",
    "data.trails.no_rows": "No hay filas de trayectorias guardadas que coincidan con la selección.",
    "data.trails.withheld": "Configuración de trayectorias retenida por la puerta de privacidad.",
    "data.trails.unavailable": (
        "Configuración de trayectorias guardada no disponible; las trayectorias son desconocidas."
    ),
    "data.trails.filters_unsupported": (
        "Solo los filtros de región y resources aplican a los ítems 9.1 y 9.2."
    ),
    "data.trails.scope.single": "una región",
    "data.trails.scope.multi": "multirregión",
    "data.trails.scope.organization": "organización",
    "data.trails.scope.unknown": "ámbito desconocido",
    "data.trails.state.logging": "registrando",
    "data.trails.state.stopped": "detenida",
    "data.trails.state.unknown": "estado de registro desconocido",
    "data.trails.destination.own": "bucket propio",
    "data.trails.destination.outside": "fuera del inventario (otra cuenta o no legible)",
    "data.trails.destination.none": "sin bucket",
    "data.trails.destination.unknown": "clase de bucket desconocida",
    "data.trails.management.yes": "sí",
    "data.trails.management.no": "no",
    "data.trails.management.unknown": "no registrados",
    "data.trails.row": "trayectoria {name} | {region} | {scope} | {state} | {destination}",
    "data.trails.exclusion_row": (
        "trayectoria {name} | {region} | gestión: {management} | lectura/escritura: "
        "{read_write} | fuentes de gestión excluidas: {excluded} | familias de datos: "
        "{families}"
    ),
    "data.trails.none": "ninguna",
    "data.protection.filters_unsupported": (
        "Solo los filtros de región y resources aplican a los ítems 9.3 y 9.4."
    ),
    "data.protection.summary": (
        "Trayectorias: {count}. Validación de integridad desactivada: {disabled}. Buckets de "
        "trayectorias con protección contra borrado: {protected}. Sin protección contra borrado: "
        "{unprotected}."
    ),
    "data.protection.statement": (
        "La validación de integridad y el cifrado KMS son la configuración guardada de la "
        "trayectoria. La protección contra borrado es Object Lock o MFA delete en el bucket de la "
        "trayectoria; el versionado por sí solo no impide borrar. Un ajuste de MFA delete ausente "
        "se lee como nunca activado. Nunca se leen contenidos de registro."
    ),
    "data.protection.classes": (
        "Un bucket de trayectoria fuera del inventario no se lee: su protección es desconocida, "
        "nunca limpia."
    ),
    "data.protection.filters": "Filtros: región de origen exacta o nombre exacto de trayectoria.",
    "data.protection.limits": (
        "Límites: la integridad, el cifrado y la protección del bucket son configuración guardada, "
        "no verificada con datos de registro. La evidencia ausente, fallida o heredada se muestra "
        "abajo."
    ),
    "data.protection.proposals": "Hallazgos propuestos: {count} (medio, provisional).",
    "data.protection.no_findings": "Sin hallazgos propuestos.",
    "data.protection.no_rows": (
        "No hay filas de trayectorias guardadas que coincidan con la selección."
    ),
    "data.protection.row": (
        "trayectoria {name} | {region} | {destination} | validación de integridad: {integrity} | "
        "cifrado: {encryption} | versionado: {versioning} | MFA delete: {mfa} | "
        "Object Lock: {lock} | protección contra borrado: {deletion}"
    ),
    "data.protection.value.integrity.enabled": "activa",
    "data.protection.value.integrity.disabled": "desactivada",
    "data.protection.value.integrity.unknown": "desconocida",
    "data.protection.value.encryption.kms_in_account": "clave KMS de esta cuenta",
    "data.protection.value.encryption.kms_other": "clave KMS fuera de esta cuenta",
    "data.protection.value.encryption.no_kms": "sin clave KMS",
    "data.protection.value.encryption.unknown": "desconocido",
    "data.protection.value.versioning.enabled": "activado",
    "data.protection.value.versioning.suspended": "suspendido",
    "data.protection.value.versioning.not_reported": "nunca activado",
    "data.protection.value.versioning.unknown": "desconocido",
    "data.protection.value.versioning.not_applicable": "no aplica",
    "data.protection.value.mfa_delete.enabled": "activado",
    "data.protection.value.mfa_delete.not_enabled": "no activado",
    "data.protection.value.mfa_delete.unknown": "desconocido",
    "data.protection.value.mfa_delete.not_applicable": "no aplica",
    "data.protection.value.object_lock.enabled": "activado",
    "data.protection.value.object_lock.disabled": "desactivado",
    "data.protection.value.object_lock.unknown": "desconocido",
    "data.protection.value.object_lock.not_applicable": "no aplica",
    "data.protection.value.deletion.protected": "protegido",
    "data.protection.value.deletion.unprotected": "no protegido",
    "data.protection.value.deletion.unknown": "desconocido",
    "data.protection.value.deletion.not_applicable": "no aplica",
    "data.protection.finding.title": (
        "Bucket de trayectoria sin validación de integridad ni protección contra borrado"
    ),
    "data.protection.finding.description": (
        "{row}. Pregunte al cliente si alguien podría alterar o borrar estos registros sin que se "
        "note y quién revisa los cambios en el almacén de la trayectoria."
    ),
    "data.retention_trails.summary": (
        "Trayectorias: {count}. Destinos leídos: buckets de trayectoria {buckets}, grupos de "
        "logs {groups}."
    ),
    "data.retention_trails.statement": (
        "La retención es configuración guardada: un bucket muestra la caducidad de su ciclo "
        "de vida "
        "para todo el bucket y un grupo de logs su retención. No se comprueba la vida real de "
        "objetos ni de eventos."
    ),
    "data.retention_trails.flow_logs": (
        "Flow logs guardados: {count} ({types}). Solo se vincula el destino que es un log group de "
        "esta cuenta, a su retención de 7.10 (ver detalles); la expiración de los demás flow logs "
        "no está vinculada: límite declarado, nunca limpio."
    ),
    "data.retention_trails.limits": (
        "Límites: un destino cuya retención es desconocida nunca se propone. Un destino fuera del "
        "inventario se clasifica, nunca se lee ni se nombra."
    ),
    "data.retention_trails.filters": (
        "Filtros: región de origen exacta o nombre exacto de trayectoria."
    ),
    "data.retention_trails.proposals": "Hallazgos propuestos: {count} (bajo, provisional).",
    "data.retention_trails.no_findings": "Sin hallazgos propuestos.",
    "data.retention_trails.no_rows": (
        "No hay filas de trayectorias guardadas que coincidan con la selección."
    ),
    "data.retention_trails.row": "trayectoria {name} | {region} | {destinations}",
    "data.retention_trails.destination": "{kind}: {value}",
    "data.retention_trails.kind.bucket": "bucket de trayectoria",
    "data.retention_trails.kind.log_group": "grupo de logs de CloudWatch",
    "data.retention_trails.kind.outside": "fuera del inventario",
    "data.retention_trails.kind.unknown": "destino desconocido",
    "data.retention_trails.days": "{amount} días",
    "data.retention_trails.never": "sin caducidad",
    "data.retention_trails.unknown": "retención desconocida",
    "data.retention_trails.only": "único destino",
    "data.retention_trails.recorded": "ya propuesto en 7.10",
    "data.retention_trails.finding.title": "Destino de trayectoria con logs de menos de 90 días",
    "data.retention_trails.finding.description": (
        "{row}. Pregunte al cliente si existe una copia más larga en otro lugar y qué queda "
        "tras la caducidad."
    ),
    "data.trails.finding.trail_no_all_region.title": "Sin trayectoria multirregión",
    "data.trails.finding.trail_no_all_region.description": (
        "Ninguna trayectoria cubre todas las regiones en la evidencia guardada. Pregunte "
        "al cliente qué trayectoria registra la actividad de la cuenta en todas partes."
    ),
    "data.trails.finding.trail_stopped.title": "Trayectoria multirregión detenida",
    "data.trails.finding.trail_stopped.description": (
        "{row}. Pregunte al cliente si la detención es intencionada y quién lo notaría."
    ),
    "data.retention.value.rds_days": (
        "Retención de copias automáticas: {amount} días (no indica la caducidad de datos)"
    ),
    "data.retention.value.backup_plan": (
        "Plan de copias de seguridad; consulte la retención por regla y copia"
    ),
    "data.retention.value.backup_after_copy": "Borrar después de copiar",
    "data.retention.rule.lifecycle_rule": "Regla de ciclo de vida {index}",
    "data.retention.rule.backup_rule": "Regla de copia de seguridad {index}",
    "data.retention.rule.backup_copy": "Copia de respaldo {index}",
    "data.macie.summary": (
        "Resumen: {rows} filas | Macie por región: habilitado={enabled}, en pausa={paused}, "
        "no habilitado={off}, desconocido={unknown} | Trabajos de clasificación: {jobs}"
    ),
    "data.macie.filters": (
        "Filtros: region exacta, resource_type (session o classification_job) y/o resources "
        "(ID de trabajo exactos). Los filtros solo afectan a las filas; el resumen y los límites "
        "describen la cuenta."
    ),
    "data.macie.limits": (
        "Límites: solo se leen el estado del servicio y los metadatos de los trabajos (ID, tipo, "
        "estado, fecha de creación, indicador de error de la última ejecución). Nunca se leen ni "
        "se guardan: contenido de objetos, claves de objetos, muestras, contenido de hallazgos, "
        "nombres de trabajos, alcance de trabajos ni listas de buckets. El descubrimiento "
        "automatizado, los administradores delegados y las cuentas miembro no se leen, así que un "
        "servicio habilitado sin trabajos puede seguir analizando datos. Una fila de trabajo "
        "muestra que existe, no qué cubrió."
    ),
    "data.macie.no_findings": (
        "Este elemento no propone ningún hallazgo. Una fuente ausente, ilegible o antigua es un "
        "límite, nunca prueba de que el descubrimiento falte o sea completo."
    ),
    "data.macie.no_rows": (
        "No hay filas de descubrimiento guardadas que coincidan con la selección."
    ),
    "data.macie.details": "Detalles completos con citas: páginas 2–{total}.",
    "data.macie.withheld": "Evidencia de descubrimiento retenida por el control de privacidad.",
    "data.macie.unavailable": (
        "Evidencia de descubrimiento guardada no disponible; la cobertura es desconocida."
    ),
    "data.macie.label.session": "Sesión",
    "data.macie.label.job": "Trabajo",
    "data.macie.state.enabled": "Habilitado",
    "data.macie.state.paused": "En pausa",
    "data.macie.state.not_enabled": "No habilitado",
    "data.macie.state.unknown": "Desconocido",
    "data.macie.job": (
        "{id} | {type} | {status} | creado {created} | error en la última ejecución: {error}"
    ),
    "data.macie.yes": "sí",
    "data.macie.no": "no",
    "data.macie.status.not_enabled": "Servicio no habilitado; sin leer",
    "data.misplaced.summary": (
        "Resumen: marcadores de credenciales={markers} | hallazgos de Macie={findings} | "
        "recuentos de Macie leídos en {used} de {total} regiones"
    ),
    "data.misplaced.filters": (
        "Filtros: region exacta, resource_type (marker_group, macie_type, macie_severity o "
        "macie_bucket) y/o resources (código de fuente, tipo de hallazgo, gravedad o nombre de "
        "bucket exactos). Los filtros solo afectan a las filas; el resumen y los límites "
        "describen la cuenta."
    ),
    "data.misplaced.detector": (
        "Los marcadores de credenciales proceden del detector de 7.7. Aquí solo se muestran "
        "fuente, tipo y recuento, nunca un valor; consulte 7.7 para ubicaciones, longitudes y "
        "decisiones."
    ),
    "data.misplaced.privacy": (
        "Nunca se leen ni se guardan: claves de objetos, muestras, contenido de hallazgos ni "
        "contenido de objetos. Los nombres de bucket solo aparecen como recuentos agregados."
    ),
    "data.misplaced.limits": (
        "Límites de Macie: los recuentos de hallazgos no archivados son agregados separados por "
        "tipo, gravedad y nombre de bucket, sin cruzar. La API no tiene continuación, así que la "
        "lista de buckets puede estar incompleta. Solo se inspeccionan los objetos dentro del "
        "alcance de los trabajos de clasificación o del descubrimiento automatizado."
    ),
    "data.misplaced.gap": (
        "Recuentos de Macie no disponibles en {count} de {total} regiones (no habilitado, sin "
        "leer o no válido); allí solo se usa el detector."
    ),
    "data.misplaced.inconsistent": (
        "Los recuentos por tipo y por gravedad difieren en {count} regiones (los hallazgos "
        "cambiaron durante la lectura); trate esos recuentos como aproximados."
    ),
    "data.misplaced.no_findings": (
        "Este elemento no propone ningún hallazgo; los marcadores de credenciales solo se "
        "convierten en hallazgos en 7.7. Cero marcadores o cero hallazgos de Macie no demuestra "
        "que los datos estén bien ubicados."
    ),
    "data.misplaced.no_rows": "No hay filas guardadas que coincidan con la selección.",
    "data.misplaced.details": "Detalles completos con citas: páginas 2–{total}.",
    "data.misplaced.withheld": "Evidencia retenida por el control de privacidad.",
    "data.misplaced.unavailable": (
        "Evidencia guardada no disponible; los datos mal ubicados son desconocidos."
    ),
    "data.misplaced.label.marker_group": "Grupo de marcadores",
    "data.misplaced.label.macie_type": "Macie tipo",
    "data.misplaced.label.macie_severity": "Macie gravedad",
    "data.misplaced.label.macie_bucket": "Macie bucket",
    "data.misplaced.count": "recuento={count}",
    "data.misplaced.severity.Low": "Baja",
    "data.misplaced.severity.Medium": "Media",
    "data.misplaced.severity.High": "Alta",
    "data.recovery.summary": "Filas de recuperación: {count}",
    "data.recovery.by_type": "Por tipo de almacén: {counts}",
    "data.recovery.by_region": "Por región: {counts}",
    "data.recovery.declared": (
        "Declarados sensibles (almacenes seleccionados): {counts}. Solo un sí tipado y con "
        "fuente en el libro diario permite proponer hallazgos; las respuestas en texto libre "
        "no cuentan."
    ),
    "data.recovery.filters": (
        "Filtros: región exacta (incluida unknown), identificador guardado y/o código de tipo "
        "de almacén."
    ),
    "data.recovery.limits": (
        "Límites: la evidencia ausente, fallida, antigua o parcial implica un estado desconocido, "
        "no un resultado limpio. AWS Backup enumera recursos respaldados anteriormente en la "
        "región del almacén; su presencia o ausencia no demuestra protección vigente ni "
        "descarta otras vías. No se verifican asignaciones de planes, copias en otras regiones "
        "o cuentas, instantáneas independientes (incluidas las de EBS/DLM), retenciones por objeto "
        "en S3 ni pruebas de restauración. En S3 se muestra la configuración de Object Lock, "
        "no la protección de cada objeto. La retención de copias de RDS indica la configuración "
        "de PITR, no un punto de restauración disponible. En DynamoDB el estado de las copias "
        "continuas es distinto del de PITR. La retención de colas y temas está en 7.10; solo "
        "se cubren tipos inventariados (véase 7.1). Un guion indica un control no aplicable."
    ),
    "data.recovery.gaps": "Límite: {evidence} | {counts}.",
    "data.recovery.compact_gaps": "Límites por evidencia: {evidence}. Por estado: {counts}.",
    "data.recovery.coverage": "Cobertura | {evidence} | {region} | {status}",
    "data.recovery.row": (
        "{kind} | {region} | {resource} | Versionado: {versioning} | Protección contra borrado: "
        "{deletable} | Copias: {backups} | PITR: {pitr} | Retroceso: {backtrack} | "
        "AWS Backup: {service}"
    ),
    "data.recovery.proposal_summary": (
        "Hallazgo propuesto para {count} almacén(es) seleccionado(s) declarado(s) sensible(s) "
        "con una brecha explícita de configuración. Severidad media, provisional."
    ),
    "data.recovery.no_rows": (
        "No hay filas de recuperación guardadas que coincidan con la selección."
    ),
    "data.recovery.no_findings": (
        "Sin hallazgos propuestos para estas filas; no es un resultado limpio."
    ),
    "data.recovery.no_stores": (
        "No hay almacenes guardados en el inventario actual; la recuperación es desconocida."
    ),
    "data.recovery.details": ("Filas de detalle (completas, con citas) en las páginas 2-{total}."),
    "data.recovery.not_applicable": (
        "No aplicable: ausencia verificada en toda la cuenta de almacenes inventariados."
    ),
    "data.recovery.withheld": (
        "Configuración de recuperación omitida por el control de privacidad."
    ),
    "data.recovery.unavailable": (
        "Configuración de recuperación guardada no disponible; recuperación desconocida."
    ),
    "data.recovery.finding_title": (
        "Brecha de recuperación en un almacén declarado sensible (media provisional)"
    ),
    "data.recovery.status.collected": "Recopilada",
    "data.recovery.status.collected_empty": "Recopilada, sin recursos",
    "data.recovery.status.not_collected": "Sin recopilar",
    "data.recovery.status.access_denied": "Acceso denegado",
    "data.recovery.status.error": "Error de recopilación",
    "data.recovery.status.malformed": "Evidencia malformada",
    "data.recovery.status.partial": "Parcial",
    "data.recovery.status.service_disabled": "Servicio deshabilitado",
    "data.recovery.status.unverified_source": "Fuente no verificada",
    "data.recovery.status.unknown": "desconocido",
    "data.recovery.versioning.enabled": "Habilitado",
    "data.recovery.versioning.suspended": "Suspendido",
    "data.recovery.versioning.never_configured": "Nunca configurado",
    "data.recovery.versioning.disabled": "Deshabilitado",
    "data.recovery.versioning.not_applicable": "—",
    "data.recovery.versioning.unknown": "Desconocido",
    "data.recovery.deletable.protected": "Protegido",
    "data.recovery.deletable.unprotected": "No protegido",
    "data.recovery.deletable.not_applicable": "—",
    "data.recovery.deletable.unknown": "Desconocido",
    "data.recovery.backups.enabled": "Habilitadas",
    "data.recovery.backups.disabled": "Deshabilitadas",
    "data.recovery.backups.not_configured": "No configuradas",
    "data.recovery.backups.not_applicable": "—",
    "data.recovery.backups.unknown": "Desconocido",
    "data.recovery.pitr.enabled": "Habilitada",
    "data.recovery.pitr.disabled": "Deshabilitada",
    "data.recovery.pitr.not_applicable": "—",
    "data.recovery.pitr.unknown": "Desconocida",
    "data.recovery.service.recovery_point_saved": (
        "Incluido en AWS Backup con un ARN de punto guardado"
    ),
    "data.recovery.service.not_in_backup": "Fuera de la lista guardada de AWS Backup",
    "data.recovery.service.declared_no_recovery_point": (
        "Incluido en AWS Backup sin punto de recuperación guardado"
    ),
    "data.recovery.service.not_applicable": "—",
    "data.recovery.service.unknown": "Desconocido",
    "data.inventory.unavailable": "Inventario guardado no disponible; cobertura desconocida.",
    "data.inventory.bucket_region": (
        "Límite: no se ha verificado la región del bucket para {count} buckets inventariados; "
        "se indica como unknown (desconocida)."
    ),
    "data.inventory.bucket_mismatch": (
        "Límite: la evidencia de ubicación incluye {count} buckets que no constan en el "
        "inventario; las instantáneas no coinciden."
    ),
    "data.inventory.coverage": "Cobertura de inventario | {kind} | {region} | {status}",
    "data.inventory.gaps": "Brechas de inventario para {kind} (recuento de regiones): {counts}",
    "data.inventory.not_applicable": (
        "Propuesta de no aplicabilidad para 7.1: inventario vacío verificado para todos los "
        "tipos cubiertos en las regiones habilitadas y a nivel global."
    ),
    "data.inventory.row": "Almacén | {kind} | {region} | {resource}",
    "data.inventory.name_hint": "Indicio por nombre: {hints}",
    "data.inventory.details": (
        "Detalles: las páginas 2–{total} incluyen todas las filas que coinciden y la cobertura "
        "de la evidencia."
    ),
    "data.script.7.1.question": (
        "¿Qué almacenes de datos aparecen en el inventario guardado, en qué regiones y cuáles "
        "podrían contener datos sensibles?"
    ),
    "data.script.7.1.why": (
        "El auditor necesita saber dónde pueden estar los datos antes de evaluar su protección, "
        "sin confundir la falta de inventario ni un indicio con una prueba."
    ),
    "data.script.7.1.background": (
        "Use phase_facts para 7.1. Consulte recuentos, primeras filas y límites en la primera "
        "página. Filtre por región, código de tipo o identificador guardado exactos; cada fila "
        "de detalle cita su evidencia. La ubicación de un bucket procede solo de evidencia de "
        "ubicación de S3; de lo contrario, su región es desconocida. Aquí no se recopilan "
        "etiquetas de clasificación. Los nombres son indicios, no declaraciones. Pregunte al "
        "cliente por la sensibilidad del almacén indicando su tipo, identificador y región "
        "exactos. Registre la respuesta del cliente con quién la dio o de qué comunicación "
        "procede, como declaración del auditor en la bitácora. Consulte 7.3 para las claves y "
        "7.6 para los secretos y parámetros. Solo proponga no aplicabilidad si se verifica la "
        "ausencia de almacenes inventariados en toda la cuenta."
        " Para una respuesta estructurada, registre la identidad exacta y si el almacén es "
        "sensible (sí, no o sin resolver). La primera página muestra los recuentos por estado; "
        "las respuestas antiguas en texto libre no cuentan."
    ),
    "data.script.7.2.question": (
        "¿Qué almacenes están cifrados en reposo y quién administra sus claves?"
    ),
    "data.script.7.2.why": "El cifrado y el control del descifrado son protecciones distintas.",
    "data.script.7.2.background": (
        "Distinga las claves administradas por AWS de las administradas por el cliente y revise "
        "los valores regionales por defecto de los nuevos volúmenes EBS. S3 y DynamoDB cifran "
        "en reposo sin una configuración explícita. Declare como límite la configuración que "
        "no pueda verificar."
        " Use phase_facts para 7.2: revise los recuentos y límites en la primera página y las "
        "citas en el detalle. Filtre por región, tipo o identificador exacto. Solo un almacén "
        "sin cifrado verificado es un hallazgo (gravedad alta provisional); el valor "
        "regional de EBS es contexto. Proponga no aplicabilidad solo ante una ausencia verificada."
    ),
    "data.script.7.3.question": (
        "¿Qué claves existen, en qué estado están, cómo rotan y qué almacenes dependen de ellas?"
    ),
    "data.script.7.3.why": (
        "Las claves deshabilitadas o pendientes de eliminación pueden afectar la lectura y "
        "la recuperación."
    ),
    "data.script.7.3.background": (
        "Use phase_facts para 7.3. Empiece por el resumen y los límites de la primera página. "
        "Filtre por región, clave, alias o tipo de dependencia y consulte las filas con citas. "
        "Revise las claves deshabilitadas o pendientes de eliminación, sus dependencias "
        "guardadas y las regiones sin recursos no predeterminados. Trate las referencias externas "
        "como tales, sin inferir el uso ni el estado de la clave. Solo la rotación automática "
        "desactivada de una clave simétrica de cliente habilitada y compatible se propone como "
        "hallazgo medio provisional."
    ),
    "data.script.7.4.question": (
        "¿Quién figura como administrador o usuario de cada clave y mediante qué políticas "
        "o concesiones?"
    ),
    "data.script.7.4.why": (
        "La administración de claves y el descifrado no tienen por qué corresponder a las "
        "mismas identidades."
    ),
    "data.script.7.4.background": (
        "Use phase_facts para 7.4: empiece por el resumen y los límites y filtre por región, "
        "clave, principal o tipo. Use las filas con citas, sin pedir el texto heredado. "
        "Compare las declaraciones de administración y uso y confirme los principales "
        "posiblemente obsoletos. Revise las operaciones sensibles, los permisos destructivos, "
        "el material importado, la delegación y la administración sin restricciones. "
        "No son hallazgos ni demuestran acceso efectivo. Solo se proponen políticas abiertas "
        "a cualquier principal (crítico provisional) y acceso compartido con cuentas externas "
        "sin relación conocida (medio provisional). Confirme la relación con el cliente."
    ),
    "data.script.7.5.question": (
        "¿Qué identidades tienen vías declaradas de lectura o descifrado directas, "
        "administrativas o indirectas?"
    ),
    "data.script.7.5.why": (
        "Una política aislada puede ocultar vías administrativas o a través de cargas de trabajo."
    ),
    "data.script.7.5.background": (
        "Use phase_facts en 7.5. Lea primero el resumen y los límites de la página 1. Cruce los "
        "almacenes de 7.1 con la evidencia guardada de 5.10 y 6.4 y las declaraciones "
        "administrativas del repertorio indicado. Revise las citas y filtre por almacén, identidad "
        "o ruta (route). Si hay declaraciones estructuradas afirmativas de 7.1, revise solo esos "
        "almacenes; si no, revise todos los inventariados. Las rutas son señales declaradas, "
        "no acceso efectivo ni hallazgos."
    ),
    "data.script.7.6.question": "¿Cómo se almacenan, rotan y comparten los secretos y parámetros?",
    "data.script.7.6.why": (
        "Los secretos de larga duración y los parámetros sensibles guardados como texto pueden "
        "exponer credenciales."
    ),
    "data.script.7.6.background": (
        "Use phase_facts para 7.6: la primera página resume los recuentos, los filtros exactos "
        "y los límites. Revise en las filas citadas la rotación, la función, la clave, el último "
        "acceso y las declaraciones de las políticas. Distinga String y StringList de "
        "SecureString. La clave de otra cuenta es solo contexto de configuración. Proponga como "
        "crítico solo un permiso abierto a cualquier principal; como medio, cuentas externas sin "
        "una relación conocida o rotación desactivada o vencida. En las propuestas provisionales, "
        "confirme la relación con cada cuenta externa. No interprete datos ausentes como seguros. "
        "Este punto no muestra valores de parámetros; nunca se leen valores de secretos."
        " Consulte los límites de cobertura de cada fuente, identificada entre corchetes, "
        "por separado del alcance regional de la captura completa."
    ),
    "data.script.7.7.question": (
        "¿Dónde sugieren los marcadores guardados que hay credenciales en texto claro en la "
        "configuración?"
    ),
    "data.script.7.7.why": (
        "Quien puede leer la configuración podría ver credenciales que deberían estar en un "
        "gestor de secretos."
    ),
    "data.script.7.7.background": (
        "Use phase_facts para 7.7. Empiece por los recuentos, la cobertura por fuente y sus "
        "límites. Filtre por región o código exacto de fuente y consulte el detalle citado. Se "
        "muestran solo los recursos, campos y rutas estructurales validados, nunca valores. Los "
        "marcadores se proponen como "
        "hallazgos de gravedad alta provisional; confirme con el cliente antes de aceptarlos. "
        "Compruebe el inventario de AWS Secrets Manager y confirme qué gestor está aprobado. "
        "La auditoría lee en memoria los valores de parámetros en texto claro y no guarda ninguno. "
        "Las referencias simples de shell, incluso en encabezados HTTP de scripts de arranque, "
        "no son marcadores por sí solas. Tampoco lo es un valor con formato de identificador en "
        "un campo nombrado como tal. Las formas conocidas de credenciales se siguen detectando. "
        "Solo se reconocen sustituciones de comandos de lectura en formas limitadas. Los valores "
        "con signo de dólar y letras minúsculas en variables de entorno y parámetros de texto "
        "se siguen evaluando como posibles credenciales. Los tokens de webhooks y bots en las "
        "rutas de URL, los sufijos de ARN con aspecto de credencial y las URL en campos con "
        "nombres de secreto pueden generar marcadores. "
        "Revise solo el tipo, la ubicación y la longitud del marcador, nunca el valor. Registre "
        "los falsos positivos como decisiones sobre hallazgos. Declare las fuentes ilegibles y "
        "fuera de alcance; no inspeccione código, archivos ni capas de imágenes. La cobertura "
        "es parcial si se omiten valores de más de 16 384 caracteres o nombres de parámetros "
        "de SSM que empiezan por aws o ssm después de la barra inicial. Los datos de arranque "
        "binarios no compatibles y los parámetros enmascarados de CloudFormation no son legibles. "
        "Nunca siga referencias a valores de secretos administrados. No se inspeccionan las "
        "plataformas de aplicaciones, las etapas de API, la orquestación, los argumentos de Glue, "
        "las etiquetas ni las descripciones. Se revisan hasta 500 marcadores por fuente y región; "
        "si se omiten marcadores adicionales, la cobertura es parcial. Se ocultan los nombres "
        "que parecen tokens o no tienen un formato conservador. Mantenga la clave local junto "
        "al proyecto: si se pierde o queda inutilizable, restaure la original para conservar "
        "las decisiones sobre las propuestas existentes."
    ),
    "data.script.7.8.question": "¿Qué almacenes exigen conexiones cifradas?",
    "data.script.7.8.why": (
        "Un cliente puede enviar texto claro si se admite el cifrado, pero no se exige."
    ),
    "data.script.7.8.background": (
        "Revise los grupos de parámetros de las bases de datos, la configuración de "
        "certificados y las condiciones de políticas de buckets que deniegan el transporte "
        "no cifrado. Declare lo que no pueda verificar."
        " Use phase_facts para 7.8: la primera página resume los recuentos y límites y el "
        "detalle cita cada fila. Filtre por región, tipo o identificador exacto. Un certificado "
        "no demuestra que se exija TLS, y los parámetros pendientes y las denegaciones parciales "
        "no bastan. Una configuración verificada que no exige cifrado es un hallazgo de gravedad "
        "media provisional, no una prueba de acceso efectivo. Proponga no aplicabilidad solo ante "
        "una ausencia verificada de los almacenes revisados. Para el tramo cliente a "
        "CloudFront consulte 2.11: la versión TLS mínima no demuestra cifrado; una política "
        "de visitante ausente significa no comprobado, allow-all permite HTTP y https-only "
        "o redirect-to-https exigen cifrado para la entrega."
    ),
    "data.script.7.9.question": (
        "¿Se pueden recuperar los datos tras un borrado accidental o malicioso?"
    ),
    "data.script.7.9.why": (
        "Las copias de seguridad, la recuperación a un punto en el tiempo, la protección contra "
        "borrado y el versionado cubren riesgos distintos."
    ),
    "data.script.7.9.background": (
        "Lea el elemento 7.9 con phase_facts. Revise primero el resumen y los límites de la "
        "página 1. Consulte las filas citadas de versionado, protección contra borrado, copias, "
        "PITR y AWS Backup; filtre por región, identificador o tipo exactos. Registre la respuesta "
        "tipada sobre sensibilidad en 7.1. Solo un sí permite proponer un hallazgo medio "
        "provisional ante una brecha demostrada. No pruebe la restauración."
    ),
    "data.script.7.10.question": (
        "¿Qué define cuánto tiempo se conservan los datos o cuándo caducan?"
    ),
    "data.script.7.10.why": (
        "Sin una decisión de retención, los datos sensibles pueden conservarse más tiempo "
        "del necesario."
    ),
    "data.script.7.10.background": (
        "Lea el elemento 7.10 con phase_facts. Revise los recuentos y los límites de la primera "
        "página; filtre por región, tipo o identificador exacto. Consulte las filas con citas del "
        "ciclo de vida de S3, TTL de DynamoDB, retención de colas, archivo de temas y registros de "
        "CloudWatch. Un listado vacío verificado no requiere consultas por recurso. "
        "Separe la retención de copias de RDS y de reglas y copias de AWS Backup de la "
        "caducidad de los datos primarios. Pregunte al cliente por la retención que depende de la "
        "aplicación. Solo un sí en la declaración estructurada de 7.1 permite proponer un hallazgo "
        "de gravedad baja y provisional ante una carencia demostrada. La evidencia ausente, "
        "fallida o antigua es un límite."
    ),
    "data.script.7.11.question": (
        "¿Qué almacenes, copias, instantáneas o claves se comparten con otras cuentas y "
        "por qué vía?"
    ),
    "data.script.7.11.why": (
        "Las cuentas externas pueden tener una vía de acceso que no depende de ninguna "
        "identidad de esta cuenta."
    ),
    "data.script.7.11.background": (
        "Use phase_facts para 7.11: empiece por el resumen, los filtros exactos y los límites "
        "de la primera página. Cada vía cita la evidencia guardada e identifica la cuenta externa. "
        "Compare permisos de instantáneas e imágenes, políticas de buckets, tablas, secretos y "
        "claves, políticas de puntos de acceso, señales de Access Analyzer y replicación. No "
        "solicite documentos de políticas heredados. Confirme la relación con el cliente; solo "
        "las claves o los secretos sin relación conocida pueden dar lugar a hallazgos "
        "provisionales de gravedad media. Remita a 2.6 y 2.9 para la exposición pública."
    ),
    "data.script.7.12.question": (
        "¿Hay un servicio activo de descubrimiento de datos sensibles y qué trabajos de "
        "clasificación existen?"
    ),
    "data.script.7.12.why": (
        "La cobertura del descubrimiento muestra dónde ha buscado el cliente datos sensibles."
    ),
    "data.script.7.12.background": (
        "Use phase_facts para 7.12. Empiece por la primera página: estado de Macie por región, "
        "número de trabajos de clasificación, límites y la declaración de que no se proponen "
        "hallazgos. Filtre por región exacta, resource_type (session o classification_job) o ID "
        "de trabajo. Cada fila cita la evidencia guardada. Solo se leen el estado del servicio y "
        "los metadatos de los trabajos, nunca contenido de objetos, claves, muestras, contenido de "
        "hallazgos ni nombres de trabajos. El descubrimiento automatizado, los administradores "
        "delegados y las cuentas miembro no se leen: un servicio habilitado sin trabajos no "
        "prueba que no se analice nada. La evidencia ausente, fallida o antigua es un límite. "
        "Este elemento no propone hallazgos."
    ),
    "data.script.7.13.question": (
        "¿Qué recuentos de descubrimiento o marcadores de credenciales indican posibles datos "
        "sensibles en ubicaciones inesperadas?"
    ),
    "data.script.7.13.why": (
        "Las ubicaciones inesperadas merecen verificarse sin exponer los datos del cliente."
    ),
    "data.script.7.13.background": (
        "Use phase_facts para 7.13. Empiece por la primera página: totales de marcadores de "
        "credenciales y de hallazgos de Macie, límites y regiones donde solo aplica el detector. "
        "Filtre por región exacta, resource_type (marker_group, macie_type, macie_severity o "
        "macie_bucket) o resources. Los grupos de marcadores proceden del detector de 7.7 y solo "
        "muestran fuente, tipo y recuento; consulte 7.7 para ubicaciones y decisiones. Los "
        "recuentos de Macie son agregados separados por tipo, gravedad y nombre de bucket de "
        "hallazgos no archivados; la lista de buckets puede estar incompleta. Nunca muestre "
        "claves de objetos, muestras ni contenido de hallazgos. Si Macie no está habilitado, no "
        "se pudo leer o no es válido en una región, allí solo aplica el detector y se declara el "
        "límite. Un resultado cero nunca demuestra que los datos estén bien ubicados. Este "
        "elemento no propone hallazgos."
    ),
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
        "autenticación de AppSync sin emitir un juicio. Las claves de API se consideran "
        "autenticación "
        "para este recuento: se excluyen los métodos REST que solo exigen una clave de API, "
        "sin verificar una autorización independiente."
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
    "exposure.edge.viewer_leg.encrypted": "cifrado (HTTPS obligatorio o HTTP redirigido)",
    "exposure.edge.viewer_leg.not_encrypted": "no cifrado (HTTP permitido)",
    "exposure.edge.viewer_leg.not_checked": "no comprobado (faltan políticas del visitante)",
    "exposure.edge.cloudfront_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Política TLS mínima: {policy}; "
        "compatibilidad SSL: {ssl_support}; ARN de certificados: {certificates}."
        "\nTramo cliente a borde: {viewer_leg}; políticas del visitante "
        "(predeterminada y ordenadas): {viewer_policies}."
    ),
    "exposure.edge.default_certificate": (
        "certificado predeterminado de CloudFront (*.cloudfront.net)"
    ),
    "exposure.edge.cloudfront_default_tls": (
        "CloudFront {resource} ({region}), {dns}: {status}. Política TLS mínima: {policy}; "
        "compatibilidad SSL: {ssl_support}. Usa el {certificate}. "
        "El protocolo mínimo no se puede elevar sin un certificado personalizado. "
        "\nTramo cliente a borde: {viewer_leg}; políticas del visitante "
        "(predeterminada y ordenadas): {viewer_policies}."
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
    "finding.reason": "Motivo (opcional)",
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
    "closure.kept_open": (
        "Fase mantenida abierta: el auditor decidió no cerrarla; no se cerró nada."
    ),
    "live.question": "¿Autorizar este comando de AWS{warning}? [ref {reference}]: {command}",
    "live.warning": " (lee contenido del cliente)",
    "live.schema_warning_title": "La salida puede contener datos del cliente",
    "live.schema_warning_description": "La salida puede contener datos del cliente.",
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
    "capture.confirmed_regions": "Regiones confirmadas: {regions}",
    "capture.retry_may_help": "reintentar puede ayudar",
    "capture.retry_will_not_help": "reintentar no ayudará",
    "capture.repeated_cause": "misma causa en dos intentos; reintentar no ayudará",
    "capture.job_missing": "No se encontró un trabajo de captura con ese ID.",
    "capture.snapshots_unavailable": "No hay fotos de inventario o completas que se puedan leer.",
    "capture.inventory": "Última foto de inventario",
    "capture.full": "Última foto completa",
    "capture.snapshot": "{label}: {name} | Fecha: {date} | Regiones: {regions} | Huecos: {gaps}",
    "capture.gaps_unknown": "desconocidos",
    "capture.denied": (
        "acceso denegado: corrija los permisos; entonces un reintento podría recuperarlo"
    ),
    "capture.region_total": (
        "{count} regiones habilitadas; el progreso incluye una ejecución adicional del "
        "recolector global."
    ),
    "capture.progress_scope": (
        "El progreso del inventario cuenta ejecuciones de recolectores; el inventario "
        "global es una ejecución adicional, no una región habilitada."
    ),
    "capture.entries_definition": (
        "Las entradas de evidencia son entradas (clave, región) recopiladas y distintas "
        "de la familia de fotos actual, incluido el inventario vinculado; no son archivos, "
        "lecturas brutas ni filas de datos."
    ),
    "capture.retry_scope": (
        "Un reintento ejecuta todas las claves no recopiladas de la foto completa (incluido "
        "acceso denegado), agrupadas por recolector y región; una ejecución puede producir "
        "varias entradas de evidencia. No se garantiza la recuperación."
    ),
    "capture.reference": (
        "Foto completa de referencia: {snapshot}; esta foto y sus complementos sellados "
        "forman la familia de evidencia actual. La última foto completa sigue siendo la original."
    ),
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
    # Items 9.5 and 9.11 (network and service log sources, centralization).
    "logsrc.family.flow_logs": "Registros de flujo",
    "logsrc.family.load_balancers": "Balanceadores de carga",
    "logsrc.family.cloudfront": "Distribuciones de CloudFront",
    "logsrc.family.waf": "ACL web de WAF",
    "logsrc.family.api": "Etapas de API Gateway",
    "logsrc.family.buckets": "Registros de acceso a buckets",
    "logsrc.family.functions": "Registros de funciones",
    "logsrc.state.on": "activo",
    "logsrc.state.off": "inactivo",
    "logsrc.state.unknown": "desconocido",
    "logsrc.state.error": "error de entrega",
    "logsrc.state.configured": "configurado por defecto",
    "logsrc.state.not_classic": "sin registro clásico",
    "logsrc.state.no_access": "sin registro de acceso",
    "logsrc.detail.classic": "clásico",
    "logsrc.detail.not_in_read": "no está en la lectura de registros",
    "logsrc.detail.default_group": "grupo por defecto",
    "logsrc.detail.custom_group": "grupo propio",
    "logsrc.account.own": "esta cuenta",
    "logsrc.account.outside": "otra cuenta o no legible",
    "logsrc.account.unflagged": "cuenta no mostrada (S3)",
    "logsrc.status.not_collected": "no recopilado",
    "logsrc.status.access_denied": "acceso denegado",
    "logsrc.status.error": "error",
    "logsrc.status.malformed": "malformado",
    "logsrc.status.service_disabled": "servicio desactivado",
    "logsrc.status.unknown": "desconocido",
    "central.class.logs": "CloudWatch Logs",
    "central.class.s3": "S3",
    "central.class.firehose": "Firehose",
    "central.class.other": "otro servicio",
    "central.class.unknown": "no guardado",
    "logsrc.summary": (
        "Fuentes de registro: {count} | Activas: {on} | Inactivas: {off} | Desconocidas: "
        "{unknown} | Error de entrega: {error} | Configuradas por defecto: {configured} | "
        "Regiones: {regions}"
    ),
    "logsrc.summary.family": (
        "{family}: {count} | activas {on} | inactivas {off} | desconocidas {unknown} | "
        "error de entrega {error} | configuradas {configured}"
    ),
    "logsrc.summary.partial": (
        "Sin registro clásico o de acceso (no mostrado como inactivo): {partial}"
    ),
    "logsrc.filters": (
        "Filtros: región exacta (las fuentes globales solo aparecen sin filtro de región) y "
        "resource_type (flow_logs, load_balancers, cloudfront, waf, api, buckets o functions). "
        "Los filtros solo cambian las filas."
    ),
    "logsrc.filters_only": (
        "Filtros: solo se admiten la región exacta y, en el punto 9.5, resource_type."
    ),
    "logsrc.resource_type.invalid": (
        "resource_type debe ser uno de: flow_logs, load_balancers, cloudfront, waf, api, "
        "buckets, functions."
    ),
    "logsrc.limit.unknown_not_off": (
        "Límite: una fuente cuyo estado de registro no está guardado es desconocida, nunca "
        "inactiva. Un ajuste de registro ausente en CloudFront, un bucket cuya región no se "
        "recopiló y un bucket ausente de la lectura de registros son desconocidos."
    ),
    "logsrc.limit.flow_resource": (
        "Límite: los registros de flujo solo nombran el tipo de recurso, así que no se puede "
        "determinar qué VPC carece de registro de flujo."
    ),
    "logsrc.limit.s3_account": (
        "Límite: los accesos a buckets se clasifican por el inventario; otros destinos S3 no "
        "llevan indicador de cuenta."
    ),
    "logsrc.limit.waf_scope": (
        "Límite: una ACL web que no esté en el inventario ni en la lectura de registros no es "
        "visible."
    ),
    "logsrc.limit.flow_expiry": (
        "Límite: la retención de los registros de flujo no se enlaza aquí; ver el punto 9.4."
    ),
    "logsrc.limit.cloudfront_classic": (
        "Límite: en CloudFront, sin registro clásico solo cubre el ajuste clásico; los v2 y en "
        "tiempo real no se leen."
    ),
    "logsrc.limit.api_access": (
        "Límite: en API Gateway, sin registro de acceso solo cubre el acceso de la etapa; los de "
        "ejecución no se leen."
    ),
    "logsrc.limit.destinations_unsaved": (
        "Límite: los destinos de los registros de balanceadores y de CloudFront no están "
        "guardados; se muestran como no guardados."
    ),
    "logsrc.limit.functions": (
        "Límite: los registros de funciones vienen configurados por defecto; su entrega depende "
        "del rol de ejecución y no está verificada. No se lee contenido de registros."
    ),
    "logsrc.limit.no_findings": "No se propone ningún hallazgo para los puntos 9.5 y 9.11.",
    "logsrc.limit.more_rows": (
        "{count} filas de límite más no se muestran en esta página: filtre por región exacta "
        "para verlas."
    ),
    "logsrc.limit.more_regions": "y {count} más",
    "logsrc.scope.counts": (
        "Regiones: {enabled} habilitadas, {inside} dentro del alcance confirmado de la captura."
    ),
    "logsrc.scope.out_of_scope": (
        "Límite: {count} regiones habilitadas están fuera del alcance confirmado de la captura "
        "y no se leyeron: {regions}. Su cobertura no se lee."
    ),
    "phase9.overview": (
        "Página 1 de la fase 9: los puntos 9.1 a 9.9, 9.11 y 9.12 tienen página propia. El "
        "punto 9.2 es solo configuración y no está verificado con datos: muestra selectores "
        "guardados, no eventos registrados. El punto 9.10 (detectabilidad de rutas de ataque) "
        "está pendiente de la fase 8: no tiene evidencia aquí y no se lee como detectable. El "
        "plan lo marca como obligatorio, pero no impide cerrar la fase 9 mientras la fase 8 "
        "esté abierta."
    ),
    "phase9.script.conditional_required": "obligatorio una vez cerrada la fase 8",
    "phase9.overview.closed": (
        "El punto 9.10 revisa las rutas confirmadas de la fase 8 con los registros y las alarmas "
        "guardados. Es obligatorio tras cerrar la fase 8; sin rutas confirmadas no aplica."
    ),
    "attack.detect.summary": (
        "Rutas vigentes: {considered}; excluidas: {excluded}; obsoletas: {stale}; "
        "candidatos truncados: {truncated}; búsquedas agotadas: {exhausted}."
    ),
    "attack.detect.filters": "Filtros: región exacta y/o ID de ruta en resources.",
    "attack.detect.limits": (
        "Límites: solo acciones y regiones guardadas en los enlaces. Registro y aviso son "
        "posibilidades de configuración, no eventos observados; selectores de recursos de datos, "
        "entrega, acciones desconocidas, captura ausente o fallida y candidatos truncados "
        "siguen siendo desconocidos. No se asignan hallazgos, gravedad ni confirmación "
        "automáticamente."
    ),
    "attack.detect.none": "No aplica: la fase 8 cerró sin ninguna ruta confirmada.",
    "attack.detect.no_current": (
        "No hay rutas vigentes elegibles; las excluidas u obsoletas no se consideran detectables."
    ),
    "attack.detect.path": "Ruta confirmada {path}: {links} enlaces.",
    "attack.detect.link": (
        "Enlace {number} ({kind}, {source} -> {target}): {action} en {region}; "
        "registro: {logged}; aviso: {notification}."
    ),
    "attack.detect.potential": "posible según configuración guardada (sin verificar eventos)",
    "attack.detect.unknown": "desconocido",
    "attack.detect.no_action": "sin acción API guardada",
    "attack.detect.pages": "Páginas de detalle: 2–{count}.",
    "phase9.pending.item": (
        "El punto 9.10 está pendiente de la fase 8. Ninguna evidencia ni hallazgo guardado lo "
        "cubre; su ausencia no indica que las rutas de ataque serían detectadas."
    ),
    "logsrc.limit.centralization_optional": (
        "La centralización es opcional: se muestra a partir de las clases de destino y nunca "
        "es un hallazgo. Nunca se muestran nombres de destino ni identificadores de cuentas "
        "ajenas."
    ),
    "logsrc.limit.gap": "Límite: {key} en {regions} es {status}; las fuentes ahí son desconocidas.",
    "logsrc.central.summary": (
        "Destinos: esta cuenta {own} | otra cuenta {outside} | cuenta no mostrada (S3) "
        "{unflagged} | no guardados {unknown}"
    ),
    "logsrc.central.by_class": (
        "Por clase: CloudWatch Logs {logs} | S3 {s3} | Firehose {firehose} | otro {other}"
    ),
    "logsrc.central.trails": (
        "Destinos de trails: esta cuenta {own} | otra cuenta {outside} | sin bucket {none} | "
        "desconocido {unknown}"
    ),
    "logsrc.row.destination": "Destino | {service} | {account}",
    "logsrc.row.no_destination": "Destino: ninguno guardado",
    "logsrc.row.unknown_destination": "Destino: no guardado",
    "logsrc.row.trail": "Trail | {region} | {name} | {destination}",
    "logsrc.row.source": "{family} | {region} | {identity} | {state}{detail}",
    "logsrc.none": "No hay filas guardadas que coincidan con la selección.",
    "logsrc.withheld": "Evidencia de fuentes de registro retenida por la puerta de privacidad.",
    "logsrc.unavailable": "No se pudo leer la evidencia de fuentes de registro.",
    "attack.objective": (
        "Determinar si la evidencia guardada forma rutas de ataque de extremo a extremo "
        "hasta objetivos graves, o explicar por qué no se conectan."
    ),
    "attack.milestone": (
        "Revisar cada enlace, registrar exclusiones y qué corta cada ruta confirmada; "
        "el corte mínimo es una pista, no un arreglo automático."
    ),
    "attack.assumed_compromise": "compromiso supuesto (carga privada hipotética)",
    "attack.network_only_limit": (
        "Interfaz de red observada; sin alcance establecido hasta un objetivo. "
        "Excluida hasta calcular una ruta."
    ),
    "attack.script.8.1.title": "Puntos de partida",
    "attack.script.8.1.question": "¿Qué posiciones permiten iniciar una ruta de forma realista?",
    "attack.script.8.1.why": "Una ruta importa solo si alguien puede iniciarla.",
    "attack.script.8.1.background": (
        "Leer phase_facts 8.1 página 1 y luego las páginas citadas. "
        "Las cuentas externas se muestran con alias, no con el ID de cuenta original."
    ),
    "attack.script.8.2.title": "Objetivos",
    "attack.script.8.2.question": (
        "¿Qué almacenes sensibles, señales administrativas y controles importan?"
    ),
    "attack.script.8.2.why": "Los objetivos diferencian los impactos.",
    "attack.script.8.2.background": "Leer phase_facts 8.2 página 1 y luego las páginas citadas.",
    "attack.script.8.3.title": "De Internet a los datos",
    "attack.script.8.3.question": "¿Llega una entrada pública a datos sensibles declarados?",
    "attack.script.8.3.why": "El acceso externo a datos sensibles merece atención.",
    "attack.script.8.3.background": "Leer phase_facts 8.3 página 1 y los detalles citados.",
    "attack.internet.summary": (
        "Considerados: {starts} inicios, {objectives} objetivos; excluidos: {excluded}; "
        "candidatos: {paths}. Páginas de detalle: 2-{pages}."
    ),
    "attack.internet.limits": (
        "Límites: solo pruebas guardadas; sin llamada AWS ni ejecución. 6 eslabones; "
        "máximo 3 por pareja; truncados: {truncated}; presupuesto agotado: {exhausted}. "
        "Solo roles EC2 y lecturas S3, DynamoDB y API de datos de clúster RDS. "
        "Las señales IAM no prueban acceso efectivo; los puertos públicos no prueban "
        "ejecución. Sin confirmación ni gravedad automáticas; cobertura ausente no es limpia."
    ),
    "attack.internet.filters": (
        "Filtros: región exacta, resource_type public_entry y recursos de entrada; "
        "identity no selecciona entradas públicas."
    ),
    "attack.internet.considered": "Considerado",
    "attack.internet.excluded": "Excluido",
    "attack.internet.boundary": "sin entrada pública efectiva; la frontera interrumpe la ruta",
    "attack.internet.no_role": "sin vínculo de rol observado; falta el eslabón de identidad",
    "attack.internet.role_signal": "el alcance público no prueba adquisición del rol",
    "attack.internet.unsafe": "identificador no representable de forma segura",
    "attack.internet.undeclared": "sin declaración afirmativa de sensibilidad con origen",
    "attack.internet.not_modelled": "enlace de acceso no modelado para este tipo de almacén",
    "attack.internet.none": "ninguno",
    "attack.internet.gap": "pruebas ausentes o ilegibles; sin veredicto limpio",
    "attack.internet.no_path": "Sin ruta",
    "attack.internet.basis": (
        "base: {starts} inicios públicos y {objectives} objetivos declarados considerados; "
        "sin cadena continua demostrada"
    ),
    "attack.internet.not_confirmable": "deducida; no confirmable",
    "attack.internet.candidates": "Los candidatos son hipótesis, no rutas confirmadas.",
    "attack.script.8.4.title": "De identidad limitada a administrador",
    "attack.script.8.4.question": (
        "¿Puede una identidad limitada alcanzar la administración de la cuenta?"
    ),
    "attack.script.8.4.why": "Un usuario comprometido puede controlar la cuenta.",
    "attack.script.8.4.background": (
        "Leer phase_facts 8.4 página 1 y sus detalles citados; los enlaces deducidos "
        "no son confirmables."
    ),
    "attack.script.8.7.title": "Borrado de rastros y persistencia",
    "attack.script.8.7.question": "¿Puede una ruta borrar rastros o preservar acceso?",
    "attack.script.8.7.why": "Cambiar controles puede ocultar actividad o preservar acceso.",
    "attack.script.8.7.background": (
        "Leer phase_facts 8.7 página 1 y las páginas citadas; "
        "los enlaces deducidos no son confirmables."
    ),
    "attack.script.8.8.title": "Validación de cada ruta",
    "attack.script.8.8.question": "¿Qué enlaces están verificados y qué interrumpe la ruta?",
    "attack.script.8.8.why": "Una ruta sin validar es una hipótesis, no un hallazgo confirmado.",
    "attack.script.8.8.background": (
        "Leer phase_facts 8.8 página 1 y todos los detalles citados. Comparar la evidencia "
        "actual con la huella guardada; las conclusiones obsoletas requieren revalidación. "
        "Los enlaces manuales requieren evidencia existente. Solo el auditor confirma, "
        "descarta o determina la gravedad."
    ),
    "attack.script.8.9.title": "Corte mínimo y prioridad",
    "attack.script.8.9.question": "¿Qué arreglo corta más rutas confirmadas?",
    "attack.script.8.9.why": "Los enlaces compartidos orientan la remediación del auditor.",
    "attack.script.8.9.background": (
        "Leer phase_facts 8.9 página 1 y los detalles citados. Solo cuentan rutas "
        "vigentes, confirmadas por el auditor y totalmente verificadas. El corte "
        "voraz es una pista, no una estimación del esfuerzo; el auditor decide."
    ),
    "attack.cut.summary": (
        "Confirmadas: {confirmed}; excluidas: {excluded}; candidatas truncadas: {truncated}."
    ),
    "attack.cut.limits": (
        "Límites: seis enlaces, tres por par; búsqueda acotada; falta de "
        "cobertura no significa seguridad. Sin estimación del esfuerzo."
    ),
    "attack.cut.filters": (
        "Filtros exactos: region (enlace), resource_type (manual/generated), "
        "resources (id de ruta), identity (origen)."
    ),
    "attack.cut.per_path": "Corte mínimo de la ruta (un enlace)",
    "attack.cut.priority": "Pista de prioridad",
    "attack.cut.breaks": "interrumpe {count} rutas",
    "attack.validation.summary": (
        "Considerados: {considered}; excluidos por filtros: {excluded}; truncados: {truncated}."
    ),
    "attack.validation.limits": (
        "Máximo 6 enlaces y 3 candidatos por par inicio-objetivo; la búsqueda limitada "
        "puede omitir rutas. La falta de evidencia es un límite, no un dictamen limpio; "
        "no se ejecuta ninguna ruta."
    ),
    "attack.validation.filters": (
        "Filtrar por región exacta del enlace, tipo de objetivo (manual para rutas "
        "manuales), id de ruta o identidad inicial."
    ),
    "attack.validation.state": "Juicio",
    "attack.validation.confirmable": "Todos los enlaces verificados",
    "attack.validation.considered": "considerado",
    "attack.validation.confirmed": "confirmado",
    "attack.validation.discarded": "descartado",
    "attack.validation.to_revalidate": "por revalidar",
    "attack.validation.not_confirmable": "no confirmable",
    "attack.validation.legacy": "heredado, sin validar, nunca confirmable",
    "attack.erasure.considered": "Considerado",
    "attack.erasure.excluded": "Excluido",
    "attack.erasure.deduced": "deducido; no confirmable",
    "attack.erasure.gap": (
        "sin permiso aplicable, denegación explícita, permiso ilegible o límite no resuelto; "
        "enlace no establecido"
    ),
    "attack.erasure.empty": "Sin enlace guardado de cambio de control; no es un dictamen limpio.",
    "attack.erasure.summary": (
        "Considerados: {considered}; excluidos: {excluded}; candidatos truncados: {truncated}. "
        "Siguen páginas de detalle."
    ),
    "attack.erasure.limits": (
        "Límites: 6 enlaces; máximo 3 por par inicio-objetivo. Solo permisos de identidad "
        "guardados de 5.9; controles de destino, SCP, políticas de sesión y recurso y condiciones "
        "no se evalúan completamente. Los cambios de red sugieren persistencia, no acceso "
        "duradero. Sin llamadas AWS, ejecución, gravedad ni confirmación automática."
    ),
    "attack.erasure.filters": (
        "Filtros: región global exacta, tipo de objetivo, identificador de objetivo o identidad, "
        "ARN de identidad."
    ),
    "attack.account_admin": "administración de la cuenta",
    "attack.third_party.considered": "Considerado",
    "attack.third_party.excluded": "Excluido",
    "attack.third_party.not_sensitive": "Sin objetivo sensible declarado; sin ruta",
    "attack.third_party.unsupported": "Enlace no modelado para este almacén",
    "attack.third_party.trust_limit": "Sin confianza hacia un rol administrador; sin ruta",
    "attack.third_party.gap": "Falta cobertura guardada; no es un dictamen limpio",
    "attack.third_party.no_path": (
        "Sin ruta: {starts} cuentas externas y {objectives} objetivos considerados; "
        "ningún enlace compatible los conecta"
    ),
    "attack.third_party.summary": (
        "Cuentas externas consideradas: {starts}; objetivos: {objectives}; "
        "excluidos: {excluded}; rutas candidatas: {paths}; truncadas: {truncated}"
    ),
    "attack.third_party.limits": (
        "Límite: hasta 6 enlaces, 3 rutas por pareja origen-objetivo; "
        "expansión agotada: {exhausted}. IAM, condiciones, SCP, límites y acceso efectivo "
        "a recursos no evaluados completamente; enlaces deducidos no confirmables; "
        "sin gravedad ni confirmación automática."
    ),
    "attack.third_party.filters": (
        "Filtros exactos: región, resource_type=external_account, "
        "resources=ID de cuenta, identity=ID de cuenta."
    ),
    "attack.script.8.6.title": "Desde un tercero u otra cuenta",
    "attack.script.8.6.question": "¿Pueden cuentas externas alcanzar objetivos sensibles?",
    "attack.script.8.6.why": "El acceso externo no depende de la seguridad del cliente.",
    "attack.script.8.6.background": (
        "Leer phase_facts 8.6 página 1 y detalles citados; las cuentas externas se "
        "muestran con alias, no con el ID de cuenta original; enlaces deducidos no confirmables."
    ),
    "attack.identity_admin.considered": "Considerado",
    "attack.identity_admin.excluded": "Excluido",
    "attack.identity_admin.deduced": "deducido; no confirmable",
    "attack.identity_admin.unconfirmed": "administración no evaluada completamente",
    "attack.identity_admin.broken": (
        "una denegación explícita rompe el enlace o no hay permiso aplicable"
    ),
    "attack.identity_admin.boundary": "el límite de permisos bloquea la acción",
    "attack.identity_admin.unknown": (
        "política ilegible o condición sin resolver; enlace no establecido"
    ),
    "attack.identity_admin.no_rows": (
        "No hay señales de identidad coincidentes; no es una conclusión limpia."
    ),
    "attack.identity_admin.summary": (
        "Considerados: {considered}; excluidos: {excluded}; candidatos truncados: "
        "{truncated}. Siguen las páginas de detalle."
    ),
    "attack.identity_admin.limits": (
        "Límites: 6 enlaces; máximo 3 por pareja inicio-objetivo; solo se evalúan "
        "permisos de identidad guardados y denegaciones explícitas. Límites de "
        "permisos, SCP, políticas de sesión y recursos y condiciones no se evalúan "
        "por completo. Sin llamadas AWS, rutas ejecutadas, gravedad ni confirmación automática."
    ),
    "attack.identity_admin.filters": (
        "Filtros: región global exacta, clase identidad, ARN de identidad o ARN en resources."
    ),
    "attack.script.8.5.title": "Desde un componente comprometido",
    "attack.script.8.5.question": "¿Puede un componente comprometido alcanzar un objetivo?",
    "attack.script.8.5.why": "La contención limita el impacto del fallo de un componente.",
    "attack.script.8.5.background": (
        "Leer phase_facts 8.5 página 1 y luego las páginas citadas. Se consideran "
        "exposición pública y compromiso hipotético; no se ejecuta ninguna ruta."
    ),
    "attack.component.summary": (
        "Candidatas: {candidates}; inicios considerados: {starts}; objetivos: {objectives}; "
        "excluidos: {excluded}; truncadas: {truncated}; páginas de detalle: 2-{pages}."
    ),
    "attack.component.limits": (
        "Límites: solo evidencia guardada, sin llamadas AWS ni rutas ejecutadas. El alcance "
        "de red se calcula, no se prueba. La administración no está totalmente evaluada. "
        "Solo roles administradores y datos sensibles declarados son objetivos aquí; "
        "los cambios de controles de seguridad corresponden a 8.7. "
        "Los enlaces desconocidos y la cobertura ausente no demuestran contención. Máximo "
        "6 enlaces; 3 candidatas por par inicio-objetivo; presupuesto agotado: {exhausted}. "
        "Sin confirmación ni gravedad automática: decide el auditor."
    ),
    "attack.component.coverage": (
        "Brechas de evidencia: administración {admin}; inventarios de cargas {workloads}; "
        "cálculos de red no resueltos {network}; cobertura/rutas de datos {stores}; "
        "señales de lectura condicionadas excluidas {guarded}. "
        "Estos límites no prueban la ausencia de rutas."
    ),
    "attack.component.filters": (
        "Filtros exactos: región, tipo de inicio (resource_type), identificador (resources), "
        "rol asociado (identity)."
    ),
    "attack.component.considered": "Considerado",
    "attack.component.role_observed": "rol asociado resuelto",
    "attack.component.network_observed": "interfaz de red guardada; alcance calculado por separado",
    "attack.component.no_path": (
        "Sin ruta desde los inicios considerados hasta los objetivos guardados. "
        "La falta de rol, permiso o enlace de red no prueba contención."
    ),
    "attack.component.no_role": "Sin rol asociado verificado ni enlace de red aplicable",
    "attack.component.excluded": "Excluido",
    "attack.component.undeclared": "sin declaración afirmativa de sensibilidad con origen",
    "attack.limits": (
        "Solo hechos guardados de las fases 2–7 y herramientas de cálculo existentes; sin "
        "llamadas AWS, acciones contra la cuenta ni ejecución de rutas. Revisar inicios y "
        "objetivos considerados, exclusiones y lagunas en la página 1 de cada punto. Búsqueda: "
        "hasta 6 enlaces, máximo 3 por pareja inicio-objetivo; cada página 1 informa sus "
        "candidatos truncados y límites. Un enlace deducido no permite confirmar la ruta; "
        "solo el auditor confirma, descarta y asigna gravedad. Solo se modela esta cuenta, "
        "no el sistema operativo, la aplicación ni otra cuenta. Se heredan los límites del "
        "trazado y del evaluador de permisos; no se estima la probabilidad. Los puntos 8.10 "
        "y 8.11 quedan fuera de la entrega. Tras cerrar la fase 8, 9.10 es obligatorio para "
        "rutas confirmadas (no aplica si no hay ninguna)."
    ),
    "attack.summary": (
        "Considerados: {considered}; excluidos: {excluded}. Páginas de detalle: 2-{pages}."
    ),
    "attack.plan_limits": (
        "Límites: solo hechos guardados; sin llamadas AWS ni ejecución de rutas. La falta "
        "de cobertura es un límite, nunca una conclusión limpia. Límite de búsqueda: "
        "6 enlaces; máximo por pareja: 3; candidatos truncados: 0 (solo inventario; "
        "sin búsqueda). Sin confirmación ni gravedad automática."
    ),
    "attack.admin_limit": (
        "Administración no evaluada completamente: no se modelan las políticas de sesión, "
        "políticas de recursos, RCP ni algunas condiciones. La clasificación de un objetivo "
        "no cambia el estado verificado/deducido de los enlaces."
    ),
    "attack.filters": (
        "Filtros: región exacta, clase (resource_type), identificador guardado (resources), "
        "identidad."
    ),
    "attack.admin_state": "administración no evaluada completamente",
    "attack.broad_state": "señal de política amplia",
    "attack.privilege_state": (
        "señal de permisos para cambiar privilegios; acceso efectivo no confirmado"
    ),
    "attack.enabled": "habilitado",
    "attack.disabled": "no habilitado",
    "attack.considered": "Considerado",
    "attack.excluded": "Excluido",
    "attack.undeclared": "sin declaración afirmativa de sensibilidad con fuente",
    "attack.no_signal": "sin señal de permisos administrativos",
    "attack.missing": "evidencia ausente o ilegible; no se puede clasificar",
    "attack.no_rows": "No hay entradas guardadas que coincidan; esto no demuestra ausencia.",
}

_TRANSLATIONS = {"es": _ES}


def engine_text(key: str, language: str = "en", /, **values: object) -> str:
    """Render a text template without translating any substituted values."""
    return _TRANSLATIONS.get(language, {}).get(key, _EN[key]).format(**values)


def review_refusal(error: Exception, language: str) -> str:
    """Use only engine-owned bilingual reasons; never expose raw exception text."""
    key = f"review.reason.{error}"
    if "requires a readable full snapshot" in str(error):
        key = "review.reason.full snapshot required"
    if key not in _EN or key not in _ES:
        key = "review.reason.invalid"
    return engine_text("review.error", language, reason=engine_text(key, language))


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
