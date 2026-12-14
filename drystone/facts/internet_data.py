"""Exact saved-policy selectors for item 8.3; no effective-access claims."""

from drystone.facts.iam.data_access_permissions import STORES

# A selector must identify the *declared inventory resource*, not just its service.
# RDS db-user identifiers are not joined to 7.1 DB instance identifiers by saved facts.
READ_ACTIONS = {
    "s3_bucket": frozenset({"s3:GetObject", "s3:GetObjectVersion"}),
    "dynamodb_table": frozenset(
        {
            "dynamodb:GetItem",
            "dynamodb:BatchGetItem",
            "dynamodb:Query",
            "dynamodb:Scan",
            "dynamodb:ExportTableToPointInTime",
        }
    ),
    "rds_cluster": frozenset({"rds-data:ExecuteStatement"}),
}


def access_actions(kind, region, resource, statement, *, partition, account_id):
    """Return only action names whose explicit Resource covers this exact saved store."""
    if STORES not in statement.get("families", ()):
        return ()
    scope = statement.get("resource_scope", {})
    if scope.get("field") != "Resource":
        return ()
    matched = READ_ACTIONS.get(kind, frozenset()).intersection(statement.get("matched_actions", ()))
    if not matched:
        return ()
    if kind == "s3_bucket":
        allowed = {"*", f"arn:{partition}:s3:::{resource}/*"}
    elif kind == "dynamodb_table":
        allowed = {"*", f"arn:{partition}:dynamodb:{region}:{account_id}:table/{resource}"}
    elif kind == "rds_cluster":
        allowed = {"*", f"arn:{partition}:rds:{region}:{account_id}:cluster:{resource}"}
    else:
        return ()
    return tuple(sorted(matched)) if allowed.intersection(scope.get("values", ())) else ()
