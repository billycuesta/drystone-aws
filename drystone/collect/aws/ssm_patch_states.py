"""Collect regional SSM patch states for managed EC2 instances, never patch content."""

from collections.abc import Mapping

from drystone.audit.instance_access_archive import INSTANCE_INFO, project_page
from drystone.audit.network_path_archive import MalformedNetworkListing
from drystone.audit.ssm_patch_states_archive import COLLECTOR, clean_state
from drystone.collect.aws.network_connections import entry
from drystone.collect.base import Collector

PATCH_STATES = "ssm/instance_patch_states"
_LISTING = "ssm:DescribeInstanceInformation"
_PATCHES = "ssm:DescribeInstancePatchStates"
# DescribeInstancePatchStates accepts at most 50 instance IDs per call.
_BATCH_SIZE = 50


def _batched(items, size):
    for start in range(0, len(items), size):
        yield items[start : start + size]


def _managed_instance_ids(client):
    ids, seen = [], set()
    pages = client.get_paginator("describe_instance_information").paginate(
        Filters=[{"Key": "ResourceType", "Values": ["EC2Instance"]}]
    )
    for page in pages:
        for row in project_page(INSTANCE_INFO, page):
            value = row["InstanceId"]
            if value in seen:
                raise MalformedNetworkListing
            seen.add(value)
            ids.append(value)
    return ids


def _project(row, requested):
    clean = clean_state(row)
    if clean["InstanceId"] not in requested:
        raise MalformedNetworkListing
    return clean


def _patch_states(client):
    ids = _managed_instance_ids(client)
    states, seen = [], set()
    for batch in _batched(ids, _BATCH_SIZE):
        requested = set(batch)
        pages = client.get_paginator("describe_instance_patch_states").paginate(
            InstanceIds=list(batch)
        )
        for page in pages:
            rows = page.get("InstancePatchStates") if isinstance(page, Mapping) else None
            if "Error" in page or not isinstance(rows, list):
                raise MalformedNetworkListing
            for row in rows:
                clean = _project(row, requested)
                if clean["InstanceId"] in seen:
                    raise MalformedNetworkListing
                seen.add(clean["InstanceId"])
                states.append(clean)
    return {"InstancePatchStates": states}


def _read(ctx, region):
    return _patch_states(ctx.client("ssm", region))


class SsmPatchStatesCollector(Collector):
    """Regional patch-state summaries for SSM managed EC2 instances.

    Reads only counts, operation metadata and identifiers; patch titles, KB ids and
    any other per-patch detail are never retained.
    """

    service = COLLECTOR
    produces = {PATCH_STATES: (_LISTING, _PATCHES)}

    def collect(self, ctx):
        for region in ctx.regions:
            yield entry(ctx, region, PATCH_STATES, self.produces[PATCH_STATES], _read, ctx, region)
