"""Collect regional VPC rules and endpoint attachments in the full snapshot."""

from drystone.audit.network_path_archive import (
    MalformedNetworkListing,
    aws_error_code,
    project_page,
)
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import classify_error, error_code
from drystone.core.evidence import CollectionStatus

_LIST = "DescribeManagedPrefixLists"
_GET = "GetManagedPrefixListEntries"


def _gap(exc):
    code = (
        "MalformedNetworkListing"
        if isinstance(exc, MalformedNetworkListing)
        else aws_error_code(error_code(exc))
    )
    return classify_error(exc), code


def _entries(client, row):
    owner = row.get("OwnerId")
    if owner == "AWS" or not isinstance(owner, str) or not owner:
        return row  # Never read entries unless the owner is known and customer-managed.
    entries = []
    try:
        for page in client.get_paginator("get_managed_prefix_list_entries").paginate(
            PrefixListId=row["PrefixListId"],
        ):
            member, projected = project_page("ec2", _GET, page)
            entries.extend(projected[member])
    except Exception as exc:  # noqa: BLE001 - discard every entry from a failed listing
        status, code = _gap(exc)
        return dict(row, EntriesStatus=status.value, EntriesErrorCode=code)
    return dict(row, Entries=entries)


class NetworkPathEvidenceCollector(Collector):
    service = "network_path_evidence"
    produces = {
        "ec2/security_group_rules": ("ec2:DescribeSecurityGroupRules",),
        "ec2/network_acls": ("ec2:DescribeNetworkAcls",),
        "ec2/network_interfaces": ("ec2:DescribeNetworkInterfaces",),
        "lambda/network_configurations": ("lambda:ListFunctions",),
        "ec2/managed_prefix_lists": (f"ec2:{_LIST}", f"ec2:{_GET}"),
    }

    def collect(self, ctx):
        for region in ctx.regions:
            clients = {}
            for key, actions in self.produces.items():
                service, operation = actions[0].split(":")
                try:
                    if service not in clients:
                        clients[service] = ctx.client(service, region)
                    client = clients[service]
                    rows = []
                    for page in self._pages(client, operation):
                        member, projected = project_page(service, operation, page)
                        rows.extend(projected[member])
                except Exception as exc:  # noqa: BLE001 - any failed page invalidates this key
                    status, code = _gap(exc)
                    yield _build_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=actions,
                        data=None,
                        status=status,
                        code=code,
                        message=code,
                    )
                else:
                    if operation == _LIST:
                        # Complete the regional listing before issuing per-list reads.
                        rows = [_entries(client, row) for row in rows]
                    yield _build_entry(
                        ctx,
                        key=key,
                        region=region,
                        api_calls=actions,
                        data=rows,
                        status=CollectionStatus.collected,
                    )

    @staticmethod
    def _pages(client, operation):
        if operation == "DescribeSecurityGroupRules":
            yield from client.get_paginator("describe_security_group_rules").paginate(
                PaginationConfig={"PageSize": 1000},
            )
        elif operation == "DescribeNetworkAcls":
            yield from client.get_paginator("describe_network_acls").paginate(
                PaginationConfig={"PageSize": 1000},
            )
        elif operation == "DescribeNetworkInterfaces":
            yield from client.get_paginator("describe_network_interfaces").paginate(
                PaginationConfig={"PageSize": 1000},
                IncludeManagedResources=True,
            )
        elif operation == _LIST:
            yield from client.get_paginator("describe_managed_prefix_lists").paginate()
        elif operation == "ListFunctions":
            yield from client.get_paginator("list_functions").paginate()
        else:
            raise ValueError("unsupported network path evidence operation")
