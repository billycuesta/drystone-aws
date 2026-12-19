"""Check diagram assertions against collected records, not arbitrary evidence text."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.logbook.citations import SnapshotCitation, check_citation, read_snapshot_entry
from drystone.privacy.account_aliases import resolve_citation_input
from drystone.project.snapshots import SnapshotView

# Top-level arrays that introduce drawn elements in the native Archify schemas.
ELEMENTS = {
    "architecture": (("components",), ("connections",), ("boundaries",)),
    "workflow": (("nodes",), ("edges",), ("lanes", "phases", "groups")),
    "sequence": (("participants",), ("messages", "activations"), ("segments",)),
    "dataflow": (("nodes",), ("flows",), ("stages",)),
    "lifecycle": (("states",), ("transitions",), ("groups",)),
    "erd": (("entities",), ("relationships",), ()),
    "class": (("types",), ("relationships",), ()),
    "tree": (("nodes",), (), ()),
    "timeline": (("events",), (), ("lanes",)),
    "waterfall": (("spans",), (), ()),
}
_COMMON_FIELDS = frozenset({"schema_version", "diagram_type", "meta", "title", "cards"})
_LAYOUT_TYPES = {"architecture", "workflow", "erd", "class", "tree", "timeline", "waterfall"}
_EXTRA_FIELDS = {"workflow": {"mainPath", "semanticChecks"}, "lifecycle": {"mainPath"}}
# Array-valued fields are handled by the same reference check as individual ids.
_ELEMENT_REFERENCES = {
    "activations": {"participant": "participants"},
    "boundaries": {"wraps": "components"},
    "events": {"lane": "lanes"},
    "groups": {"lane": "lanes"},
    "nodes": {"lane": "lanes", "parent": "nodes"},
    "phases": {"nodeIds": "nodes"},
    "spans": {"parent": "spans"},
    "states": {"group": "groups"},
}
MARKS = {"inference": "[I]", "auditor_statement": "[A]"}
_LABEL = {"events": "title", "spans": "name"}
_DETAILS = ("sublabel", "subtitle", "explanation", "description", "tag", "note")
# Directed pairs with an explicit meaning in a single record. Do not join unrelated rows
# or accept a string containing a citation or both endpoint names as proof of a link.
_PAIRS = (
    ("from", "to"),
    ("source", "target"),
    ("parent", "child"),
    ("VpcId", "SubnetId"),
    ("VpcId", "GroupId"),
    ("SubnetId", "InstanceId"),
)
_PREDICATES = ("label", "kind", "type", "relationship", "action")
# Identify the owner of each EC2 record and the fields that can reference another resource.
# An identifier in a tag or in another record doesn't establish a connection.
_EC2_LINKS = {
    "subnets": ("Subnets", "SubnetId", ((None, "VpcId"),)),
    "internet_gateways": ("InternetGateways", "InternetGatewayId", (("Attachments", "VpcId"),)),
    "nat_gateways": ("NatGateways", "NatGatewayId", ((None, "SubnetId"), (None, "VpcId"))),
    "route_tables": (
        "RouteTables",
        "RouteTableId",
        (
            (None, "VpcId"),
            ("Routes", "GatewayId"),
            ("Routes", "NatGatewayId"),
            ("Associations", "SubnetId"),
            ("Associations", "GatewayId"),
        ),
    ),
}


@dataclass(frozen=True)
class Issue:
    element: str
    reason: str
    citation: int | None = None
    identifier: str | None = None
    expected_field: str | None = None


def candidate_fields(diagram_type: str) -> set[str]:
    fields = {*_COMMON_FIELDS, *(key for group in ELEMENTS[diagram_type] for key in group)}
    if diagram_type in _LAYOUT_TYPES:
        fields |= {"layout"}
    return fields | _EXTRA_FIELDS.get(diagram_type, set())


def top_level_issues(diagram_type: str, candidate: dict[str, Any]) -> list[Issue]:
    fields = candidate_fields(diagram_type)
    nodes, edges, _ = ELEMENTS[diagram_type]
    aliases = {"nodes": nodes[0], "edges": edges[0] if edges else None}
    aliases["links"] = aliases["edges"]
    return [
        Issue(
            f"candidate field [{index}]",
            "unknown_field",
            identifier=key,
            expected_field=aliases.get(key),
        )
        for index, key in enumerate(candidate)
        if key not in fields
    ]


def _missing_ids(path: str, value: Any, ids: set[str]) -> Iterator[Issue]:
    if isinstance(value, list):
        for index, ref in enumerate(value):
            if isinstance(ref, str) and ref not in ids:
                yield Issue(f"{path}[{index}]", "missing_id", identifier=ref)
    elif isinstance(value, str) and value not in ids:
        yield Issue(path, "missing_id", identifier=value)


def _object_rows(path: str, value: Any) -> Iterator[tuple[str, dict]]:
    if isinstance(value, list):
        for index, obj in enumerate(value):
            if isinstance(obj, dict):
                yield f"{path}[{index}]", obj


def _context_references(
    candidate: dict[str, Any], diagram_type: str, node_ids: set[str], all_ids: set[str]
) -> Iterator[Issue]:
    if diagram_type in ("workflow", "lifecycle"):
        yield from _missing_ids("mainPath", candidate.get("mainPath"), node_ids)
    if diagram_type == "workflow" and isinstance(checks := candidate.get("semanticChecks"), dict):
        for field in ("allowedRoots", "allowedTerminals"):
            yield from _missing_ids(f"semanticChecks.{field}", checks.get(field), node_ids)
        for field in ("requiredEdges", "requiredPaths"):
            for path, pair in _object_rows(f"semanticChecks.{field}", checks.get(field)):
                for endpoint in ("from", "to"):
                    yield from _missing_ids(f"{path}.{endpoint}", pair.get(endpoint), node_ids)
    if isinstance(meta := candidate.get("meta"), dict):
        for path, view in _object_rows("meta.views", meta.get("views")):
            yield from _missing_ids(f"{path}.focus", view.get("focus"), all_ids)


def _nested(value: Any) -> Iterator[Any]:
    yield value
    if isinstance(value, Mapping):
        for item in value.values():
            yield from _nested(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _nested(item)


def _record_has(record: Mapping, value: str) -> bool:
    return value in record.values() or any(
        isinstance(tags, (list, tuple))
        and any(isinstance(tag, Mapping) and tag.get("Value") == value for tag in tags)
        for tags in (record.get("Tags"), record.get("TagSet"))
    )


def _node(record: Any, label: str, details: tuple[str, ...]) -> bool:
    if isinstance(record, Mapping):
        return all(_record_has(record, value) for value in (label, *details))
    return record == label and not details


def _linked(record: Mapping, source: str, target: str, claims: tuple[str, ...]) -> bool:
    predicates = [record.get(key) for key in _PREDICATES]
    return any(
        record.get(left) == source
        and record.get(right) == target
        and all(claim in (*predicates, right) for claim in claims)
        for left, right in _PAIRS
    ) or (
        not claims
        and record.get("parent") == source
        and any(record.get(field) == target for field in ("label", "name", "id"))
    )


def _ec2_linked(
    entry: EvidenceEntry, source: str, target: str, claims: tuple[str, ...]
) -> bool | None:
    """Check either orientation of an EC2 reference; None leaves other evidence to _linked."""
    namespace, _, resource = entry.key.partition("/")
    inventory = namespace == "inventory" and resource.startswith("ec2_")
    if not inventory and namespace != "ec2":
        return None
    schema = _EC2_LINKS.get(resource.removeprefix("ec2_") if inventory else resource)
    if schema is None:
        return None
    collection, identity, paths = schema
    rows = entry.data
    if isinstance(rows, Mapping):
        rows = rows.get("resources" if inventory else collection)
    if not isinstance(rows, (list, tuple)):
        return False

    for record in rows:
        if not isinstance(record, Mapping):
            continue
        owner = record.get(identity)
        if owner not in (source, target):
            continue
        peer = target if owner == source else source
        for container, field in paths:
            references = (record,) if container is None else record.get(container)
            if not isinstance(references, (list, tuple)):
                continue
            for reference in references:
                if not isinstance(reference, Mapping) or reference.get(field) != peer:
                    continue
                if field == "GatewayId" and peer == "local":
                    continue
                # A sibling route may be for a different endpoint.
                nested_values = tuple(_nested(reference)) if container else ()
                if all(_record_has(record, claim) or claim in nested_values for claim in claims):
                    return True
    return False


def _citation(raw: Any, directory: Path) -> SnapshotCitation:
    resolved = resolve_citation_input(raw, directory)
    if isinstance(resolved, str):
        text = resolved.strip()
        if text.startswith("[[evidence:") and text.endswith("]]"):
            text = text[len("[[evidence:") : -2]
        snapshot, separator, reference = text.partition("/")
        key, at, region = reference.rpartition("@")
        if not (separator and at):
            raise ValueError("not a snapshot citation")
        resolved = {"snapshot": snapshot, "key": key, "region": region}
    return SnapshotCitation.model_validate(resolved)


def validate(
    directory: Path, view: SnapshotView | None, diagram_type: str, candidate: dict[str, Any]
) -> tuple[list[Issue], dict[str, str]]:
    """Return all element issues and any verified markings. Strip Drystone fields in place."""
    nodes, edges, boundaries = ELEMENTS[diagram_type]
    issues: list[Issue] = []
    marks: dict[str, str] = {}
    labels: dict[str, str] = {}
    ids: dict[str, set[str]] = {key: set() for key in (*nodes, *edges, *boundaries)}
    rows: list[tuple[str, str, dict, Any, Any]] = []
    for key in ids:
        elements = candidate.get(key, [])
        if not isinstance(elements, list):
            issues.append(Issue(key, "shape"))
            continue
        for index, obj in enumerate(elements):
            element = f"{key}[{index}]"
            if not isinstance(obj, dict):
                issues.append(Issue(element, "shape"))
                continue
            rows.append((key, element, obj, obj.pop("citations", None), obj.pop("marking", None)))
            if isinstance(identifier := obj.get("id"), str):
                ids[key].add(identifier)
                if key in nodes:
                    if identifier in labels:
                        issues.append(Issue(element, "duplicate"))
                    labels[identifier] = _label(key, obj)

    all_ids = set().union(*ids.values())
    issues.extend(_context_references(candidate, diagram_type, set(labels), all_ids))

    @cache
    def load(citation: SnapshotCitation) -> EvidenceEntry | None:
        if view is None:
            return None
        saved = view.get((citation.key, citation.region))
        if not saved or saved[1] != citation.snapshot:
            return None
        check = check_citation(directory, citation)
        if not check.exists or check.status != CollectionStatus.collected:
            return None
        entry = read_snapshot_entry(directory, citation)
        return entry if entry == saved[0] else None

    for key, element, obj, citations, mark in rows:
        if key == "boundaries" and (
            obj.get("kind") not in ("region", "security-group")
            or (mark is not None and _label(key, obj).startswith(("vpc-", "subnet-")))
        ):
            issues.append(Issue(element, "boundary_kind"))
            continue
        fields = _ELEMENT_REFERENCES.get(key, {})
        if key in edges and key != "activations":
            fields = {"from": nodes[0], "to": nodes[0]}
        missing = [
            issue
            for field, targets in fields.items()
            if targets in ids
            for issue in _missing_ids(f"{element}.{field}", obj.get(field), ids[targets])
        ]
        if missing:
            issues.extend(missing)
            continue
        if mark is not None:
            if not isinstance(mark, str) or mark not in MARKS or citations not in (None, []):
                issues.append(Issue(element, "marking"))
            elif not _label(key, obj):
                issues.append(Issue(element, "marking_label"))
            else:
                marks[element] = mark
            continue
        if citations is None or citations == []:
            issues.append(Issue(element, "uncited"))
            continue
        if not isinstance(citations, list):
            issues.append(Issue(element, "citation_shape"))
            continue
        wrapped: set[str] = set()
        boundary_ids: set[tuple[str, str]] = set()
        for index, raw in enumerate(citations, start=1):
            try:
                citation = _citation(raw, directory)
                entry = load(citation)
            except (OSError, ValueError):
                issues.append(Issue(element, "citation_shape", index))
                continue
            if entry is None:
                issues.append(Issue(element, "unavailable", index))
                continue
            if key == "boundaries":
                identity, members = _boundary_support(obj, entry, labels, directory)
                if identity is None:
                    reason = "boundary_region" if obj.get("kind") == "region" else "boundary_group"
                    issues.append(Issue(element, reason, index))
                else:
                    boundary_ids.add((entry.region, identity))
                    wrapped.update(members)
            elif not _supports(key, obj, entry, labels, key in edges, directory):
                issues.append(Issue(element, "unsupported", index))
        if key == "boundaries":
            if len(boundary_ids) > 1:
                issues.append(Issue(element, "boundary_group_ambiguous"))
            if obj.get("wraps") and not _covers(obj["wraps"], wrapped):
                issues.append(Issue(element, "boundary_members"))

    return issues, marks


def _label(key: str, obj: dict) -> str:
    label = obj.get(_LABEL.get(key, "label"))
    return label if isinstance(label, str) and label.strip() else ""


def _reference(labels: dict[str, str], ref: Any) -> str:
    return labels.get(ref, "") if isinstance(ref, str) else ""


def _covers(refs: Any, members: set[str]) -> bool:
    return isinstance(refs, list) and all(isinstance(ref, str) and ref in members for ref in refs)


def _security_group_members(entry: EvidenceEntry, label: str) -> tuple[str | None, set[str]]:
    # A GroupId/GroupName found anywhere in evidence is not a group record: for
    # example, rules can contain references to other groups. Look only at group
    # collections or explicit resource assignments.
    matches: set[str] = set()
    membership: dict[str, set[str]] = {}

    def add(group: Any, members: set[str]) -> None:
        group_id = group.get("GroupId") if isinstance(group, Mapping) else group
        group_name = group.get("GroupName") if isinstance(group, Mapping) else None
        if isinstance(group_id, str) and group_id.startswith("sg-"):
            if label and label in (group_id, group_name):
                matches.add(group_id)
            membership.setdefault(group_id, set()).update(members)

    data = entry.data
    if isinstance(data, Mapping):
        field = "resources" if entry.key == "inventory/ec2_security_groups" else "SecurityGroups"
        if isinstance(groups := data.get(field), (list, tuple)):
            for group in groups:
                if isinstance(group, Mapping):
                    raw_members = group.get("members")
                    members = set()
                    if isinstance(raw_members, (list, tuple)):
                        members = {v for v in raw_members if isinstance(v, str)}
                    add(group, members)
    for record in _nested(data):
        if not isinstance(record, Mapping):
            continue
        members = {
            record[field]
            for field in ("InstanceId", "NetworkInterfaceId", "LoadBalancerArn")
            if isinstance(record.get(field), str)
        }
        if not members:
            continue
        if isinstance(record.get("Name"), str):
            members.add(record["Name"])
        for field in ("Groups", "SecurityGroups", "GroupSet"):
            if isinstance(assigned := record.get(field), (list, tuple)):
                for group in assigned:
                    add(group, members)
    if len(matches) == 1:
        (group_id,) = matches
        return group_id, membership[group_id]
    return None, set()


def _boundary_support(
    obj: dict, entry: EvidenceEntry, labels: dict[str, str], directory: Path
) -> tuple[str | None, set[str]]:
    label = resolve_citation_input(_label("boundaries", obj), directory)
    if obj.get("kind") == "region" and label == entry.region and entry.region != "global":
        identity = entry.region
        members = {value for value in _nested(entry.data) if isinstance(value, str)}
    elif obj.get("kind") == "security-group":
        identity, members = _security_group_members(entry, label)
    else:
        return None, set()
    return identity, {
        ref
        for ref, name in labels.items()
        if name and resolve_citation_input(name, directory) in members
    }


def _supports(
    key: str, obj: dict, entry: EvidenceEntry, labels: dict[str, str], edge: bool, directory: Path
) -> bool:
    def resolve(value: str) -> str:
        return resolve_citation_input(value, directory) if value else ""

    label = resolve(_label(key, obj))
    details = tuple(resolve(obj[k]) for k in _DETAILS if isinstance(obj.get(k), str) and obj[k])
    if key == "activations":
        # Native sequence activations use numeric positions, not message ids.
        # Evidence must record those positions and the participant together.
        start, end = obj.get("from"), obj.get("to")
        actor = resolve(_reference(labels, obj.get("participant")))
        return bool(
            actor
            and type(start) in (int, float)
            and type(end) in (int, float)
            and any(
                (r.get("participant"), r.get("from"), r.get("to")) == (actor, start, end)
                for r in _nested(entry.data)
                if isinstance(r, Mapping)
            )
        )
    if edge or obj.get("parent") is not None:
        if edge:
            source, target = (resolve(_reference(labels, obj.get(k))) for k in ("from", "to"))
            claims = tuple(
                value
                for value in (label, obj.get("kind") if key == "relationships" else None, *details)
                if isinstance(value, str) and value
            )
        else:
            source, target = resolve(_reference(labels, obj.get("parent"))), label
            claims = details
        if not source or not target:
            return False
        if key == "connections":
            linked = _ec2_linked(entry, source, target, claims)
            if linked is not None:
                return linked
        return any(
            _linked(record, source, target, claims)
            for record in _nested(entry.data)
            if isinstance(record, Mapping)
        )
    return bool(label and any(_node(v, label, details) for v in _nested(entry.data)))


def label_field(key: str) -> str:
    return _LABEL.get(key, "label")
