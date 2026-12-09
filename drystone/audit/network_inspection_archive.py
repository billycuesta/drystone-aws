"""Allowlist the metadata used to observe AWS firewall associations."""

from collections.abc import Mapping

OPERATIONS = {
    ("network_firewall", "network-firewall", "ListFirewalls"),
    ("network_firewall", "network-firewall", "DescribeFirewall"),
    ("route53_dns_firewall", "route53resolver", "ListFirewallRuleGroupAssociations"),
}


def _strings(row, *fields):
    if not isinstance(row, Mapping):
        return {}
    return {field: row[field] for field in fields if isinstance(row.get(field), str)}


def firewall(row):
    result = _strings(row, "FirewallArn", "VpcId", "FirewallPolicyArn")
    if isinstance(row, Mapping) and isinstance(row.get("SubnetMappings"), list):
        result["SubnetMappings"] = [_strings(item, "SubnetId") for item in row["SubnetMappings"]]
    return result


def association(row):
    return _strings(row, "VpcId", "FirewallRuleGroupId", "Status")


def project_archive(operation, *, params, response, error, http_status):
    params = _strings(params, "FirewallArn" if operation == "DescribeFirewall" else "NextToken")
    if error is not None or (http_status is not None and http_status >= 400):
        return params, None, _strings(error, "code"), "error"
    if not isinstance(response, Mapping):
        return params, None, None, "partial"
    if operation == "DescribeFirewall":
        row = firewall(response.get("Firewall"))
        return params, {"Firewall": row}, None, "success" if row else "partial"
    key, project = (
        ("Firewalls", lambda row: _strings(row, "FirewallArn"))
        if operation == "ListFirewalls"
        else ("FirewallRuleGroupAssociations", association)
    )
    result = _strings(response, "NextToken")
    rows = response.get(key, [])
    if not isinstance(rows, list):
        return params, result, None, "partial"
    result[key] = [project(row) for row in rows]
    return params, result, None, "success"
