"""Read access point policies as closed, account-only declarations."""

import json
from collections.abc import Mapping

from botocore.exceptions import ClientError

from drystone.audit.access_point_sharing_archive import (
    ABSENT,
    ACTIONS,
    COLLECTOR,
    KEY,
    MalformedAccessPointResponse,
    project_listing,
)
from drystone.audit.sharing_policy import named_policy_accounts
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus


def _project_policy(response, arn, ctx):
    if not isinstance(response, Mapping) or "Error" in response:
        raise MalformedAccessPointResponse
    try:
        policy = json.loads(response.get("Policy"))
    except (ValueError, TypeError, RecursionError):
        raise MalformedAccessPointResponse from None
    if (
        not isinstance(policy, Mapping)
        or not isinstance(policy.get("Statement"), (list, dict))
        or not policy["Statement"]
    ):
        raise MalformedAccessPointResponse
    signals, limited = named_policy_accounts(
        policy, "access_point", arn, ctx.partition, ctx.account_id
    )
    return {
        "Principals": sorted({signal.principal for signal in signals}),
        "PolicyLimited": limited,
    }


class AccessPointSharingCollector(Collector):
    service = COLLECTOR
    produces = {KEY: ACTIONS}

    def collect(self, ctx):
        for region in ctx.regions:
            used = ACTIONS[:1]
            try:
                client = ctx.client("s3control", region)
                points, tokens = {}, set()
                params = {"AccountId": ctx.account_id}
                while True:
                    records, token = project_listing(client.list_access_points(**params))
                    for row in records:
                        if row["Name"] in points:
                            raise MalformedAccessPointResponse
                        points[row["Name"]] = row
                    if token is None:
                        break
                    if token in tokens:
                        raise MalformedAccessPointResponse
                    tokens.add(token)
                    params["NextToken"] = token
                for name, row in points.items():
                    used = ACTIONS
                    try:
                        response = client.get_access_point_policy(
                            AccountId=ctx.account_id, Name=name
                        )
                    except ClientError as exc:
                        if (
                            error_code(exc) != ABSENT
                            or exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404
                        ):
                            raise
                        row.update(Principals=[], PolicyLimited=False)
                    else:
                        arn = f"arn:{ctx.partition}:s3:{region}:{ctx.account_id}:accesspoint/{name}"
                        row.update(_project_policy(response, arn, ctx))
            except Exception as exc:  # noqa: BLE001 - discards incomplete evidence and opaque text
                code = error_code(exc)
                if isinstance(exc, MalformedAccessPointResponse):
                    code = "MalformedAccessPointResponse"
                elif code not in ("AccessDenied", "Forbidden", "NoSuchAccessPoint"):
                    code = "AccessPointReadFailed"
                yield _build_entry(
                    ctx,
                    key=KEY,
                    region=region,
                    status=classify_error(exc),
                    data=None,
                    api_calls=used,
                    code=code,
                    message=code,
                )
            else:
                yield _build_entry(
                    ctx,
                    key=KEY,
                    region=region,
                    status=CollectionStatus.collected,
                    data=list(points.values()),
                    api_calls=used,
                )
