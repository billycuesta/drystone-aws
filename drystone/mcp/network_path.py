"""Read an offline network path from the current project snapshot in any phase."""

import json
import re
from pathlib import Path

from mcp.server.mcpserver import MCPServer

from drystone.ai.safety import CredentialLeakError
from drystone.facts.network_paths import InvalidNetworkPathFilter, network_path
from drystone.facts.tables import Origin
from drystone.mcp.i18n import engine_text
from drystone.mcp.reading import _citation_footer, _defuse_citations, _evidence_page, _wrapped
from drystone.privacy.gate import PrivacyLeakError
from drystone.project.models import resolve_project_language
from drystone.project.snapshots import current_snapshot
from drystone.project.store import load_project, project_dir

_SOURCE = "network path"


def _json(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _render(result, view, t):
    references = {}
    for item in result["evidence_keys"]:
        key, region = item["key"], item["region"]
        if (key, region) in view:
            references[key, region] = _citation_footer(
                (Origin(view[key, region][1], key, region),)
            ).strip()
    lines = []

    def line(value, citations=()):
        lines.append(" ".join((_defuse_citations(value), *citations)))

    def prefix_list(detail):
        identifier = detail.pop("prefix_list", None)
        label = detail.pop("prefix_list_label", None)
        service = detail.pop("prefix_list_service", None)
        entry = detail.pop("matching_entry", None)
        if identifier is None:
            return
        if service:
            line(f"    {t('aws_service')}: {service} ({identifier})")
        elif label:
            line(f"    {t('customer_prefix_list')}: {identifier} ({label})")
        else:
            line(f"    {t('prefix_list_id')}: {identifier}")
        if entry:
            line(f"    {t('matching_entry')}: {entry}")

    if result["verdict"]:
        line(f"{t('verdict')}: {t(result['verdict'])}")
    line(t("basis"))
    if result["status"] != "calculated":
        line(t(result["status"]))
    for side in ("source", "destination"):
        candidates = result["candidates"].get(side, ())
        endpoints = candidates or ([result[side]] if side in result else [])
        for item in endpoints:
            endpoint = {key: value for key, value in item.items() if key != "interfaces"}
            label = t("internet") if endpoint["service"] == "internet" else _json(endpoint)
            line(f"{t(side)}: {label}")
            for iface in item.get("interfaces", ()):
                line(f"  {iface['id']} ({iface['type']}) — {t(iface['attribution'])}")
    if result["paths"]:
        line(t("interfaces_only"))
        line(f"{t('allowed')}: {_json(result['allowed'])}")
        if any(row["ports"] for row in result["allowed"]):
            line(t("ephemeral"))
    for limit in result["visibility_limits"]:
        line(f"{t('limit')}: {t(limit)}")
    for path in result["paths"]:
        line("")
        line(f"{path['source']} → {path['destination']}: {t(path['verdict'])}")
        if "reason" in path:
            line(t(path["reason"]))
        for pair in path.get("address_pairs", ()):
            src, dst = pair["addresses"]
            line(f"{src} → {dst} | {t('allowed')}: {_json(pair['allowed'])}")
        for limit in path.get("visibility_limits", ()):
            line(f"{t('limit')}: {t(limit)}")
        for decision in path["decisions"]:
            primary, *also = [(ref["key"], ref["region"]) for ref in decision["evidence_refs"]]
            refs = (references[ref] for ref in (primary, *also) if ref in references)
            line(f"{t(decision['layer'])} | {t(decision['decision'])} | {'@'.join(primary)}", refs)
            for rule in decision["rules"]:
                detail = {k: v for k, v in rule.items() if k not in ("rule", "action", "direction")}
                name = t(rule["rule"]) if rule["rule"] in _RULE_LABELS else rule["rule"]
                direction = f" · {t(rule['direction'])}" if "direction" in rule else ""
                alternatives = detail.pop("prefix_list_alternatives", ())
                fields = (
                    "prefix_list",
                    "prefix_list_label",
                    "prefix_list_service",
                    "matching_entry",
                )
                primary_list = {key: detail.pop(key) for key in fields if key in detail}
                line(f"  {name} | {t(rule['action'])}{direction} | {_json(detail)}")
                prefix_list(primary_list)
                for alternative in alternatives:
                    prefix_list(dict(alternative))
    for (key, region), citation in references.items():
        line(f"{t('evidence')}: {key}@{region}", (citation,))
    return "\n".join(lines), frozenset(references.values())


_RULE_LABELS = {
    "missing_evidence",
    "implicit_deny",
    "security_groups_not_applicable",
    "same_subnet",
    "no_matching_route",
    "blackhole",
    "deleted_route_target",
    "filtered",
    "wrong_route_target",
    "unsupported_route_target",
    "cross_account_peering",
    "peering",
    "transit_gateway",
    "vpn_or_direct_connect",
    "vpc_endpoint",
    "aws_service_range",
    "appliance_route",
    "internet_gateway",
    "egress_only_gateway",
    "egress_only_ingress",
    "no_public_address",
    "nat_gateway",
    "nat_gateway_accepts_no_inbound",
    "private_nat",
    "prefix_list",
    "no_common_return_port",
    "local",
}


def register_network_path(server: MCPServer, slug: str, root: Path) -> None:
    @server.tool(name="network_path", structured_output=False)
    def network_path_tool(
        source: str,
        destination: str,
        protocol: str | int | None = None,
        port: int | None = None,
        page: int = 1,
    ) -> str:
        """Calculate a network path from saved rules, without sending traffic.

        Use a resource ID, ARN, network interface ID, `internet`, or a symbolic AWS service
        name such as `com.amazonaws.us-east-1.s3` (no resource or IP lookup) for either endpoint.
        Filter by IP protocol name/number and TCP/UDP destination port. Pages start at 1.
        Returns a reachability verdict, allowed protocols and ports, and cited decision layers.
        """
        language = resolve_project_language(load_project(slug, base=root).language)

        def t(key):
            return engine_text(f"network_path.{key}", language)

        if page < 1:
            return _wrapped(_SOURCE, t("page_start"))
        try:
            view = current_snapshot(project_dir(slug, base=root))
            if view is None:
                return _wrapped(
                    _SOURCE, f"{t('verdict')}: {t('unknown')}\n{t('basis')}\n{t('no_snapshot')}"
                )
            try:
                result = network_path(
                    (entry for entry, _ in view.values()),
                    source,
                    destination,
                    protocol=protocol,
                    port=port,
                )
            except InvalidNetworkPathFilter:
                return _wrapped(_SOURCE, t("invalid_filter"))
            text, emitted = _render(result, view, t)
            out = _evidence_page(
                text, page, "", uncapped=True, emitted=emitted, source=_SOURCE, lines=True
            )
            if language == "es":
                out = re.sub(r"^Page (\d+) of (\d+)\n", r"Página \1 de \2\n", out)
                out = re.sub(
                    r"\nPage out of range; choose 1 to (\d+)\.\n",
                    r"\nPágina fuera de rango; elige un número del 1 al \1.\n",
                    out,
                )
            return out
        except (CredentialLeakError, PrivacyLeakError):
            return _wrapped(_SOURCE, t("withheld"))
        except (OSError, ValueError):
            return _wrapped(
                _SOURCE, f"{t('verdict')}: {t('unknown')}\n{t('basis')}\n{t('unavailable')}"
            )
