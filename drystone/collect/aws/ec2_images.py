"""Describe only AMIs referenced in a full capture's linked instance inventory."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from itertools import islice

from drystone.audit.raw import _format_utc
from drystone.collect.base import Collector, _build_entry
from drystone.collect.errors import error_code
from drystone.core.evidence import CollectionStatus

INSTANCE_INVENTORY = "inventory/ec2_instances"
INSTANCE_IMAGES = "ec2/instance_images"
_ACTION = ("ec2:DescribeImages",)
# DescribeImages models NextToken/MaxResults but no ImageIds list bound. Use
# small batches of the image-id filter so paging works and invisible IDs do
# not turn otherwise successful batches into InvalidAMIID.NotFound errors.
_BATCH_SIZE = 100


def _batched(iterable, size):
    # itertools.batched is 3.12+; the project supports 3.11.
    iterator = iter(iterable)
    while batch := tuple(islice(iterator, size)):
        yield batch


def _creation_date(value):
    if isinstance(value, str):
        try:
            date = datetime.fromisoformat(value)
            if date.tzinfo is not None:
                return _format_utc(date)
        except (ValueError, OverflowError):
            pass
    return None


def _image(row):
    result = {
        key: row[key]
        for key in ("ImageId", "OwnerId", "ImageOwnerAlias")
        if isinstance(row.get(key), str) and row[key]
    }
    if date := _creation_date(row.get("CreationDate")):
        result["CreationDate"] = date
    if type(row.get("Public")) is bool:
        result["Public"] = row["Public"]
    codes = row.get("ProductCodes")
    if isinstance(codes, list) and all(
        isinstance(code, Mapping)
        and isinstance(code.get("ProductCodeType"), str)
        and isinstance(code.get("ProductCodeId"), str)
        and code["ProductCodeId"]
        for code in codes
    ):
        result["Marketplace"] = any(code["ProductCodeType"] == "marketplace" for code in codes)
    return result


def _safe_code(value):
    return (
        value
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9._-]{0,79}", value or "")
        else "DescribeImagesFailed"
    )


@dataclass(frozen=True)
class _ImageArchive:
    recorder: object

    def capture(self, **record):
        response = record["response"]
        if record["error"] is not None:
            record["error"] = {"code": _safe_code(record["error"].get("code"))}
        record["response_metadata"] = {}
        rows = response.get("Images") if isinstance(response, Mapping) else None
        record["response"] = (
            {"Images": [_image(row) for row in rows if isinstance(row, Mapping)]}
            if isinstance(rows, list)
            else None
        )
        self.recorder.capture(**record)


def _read_images(client, ids):
    found = {}
    for batch in _batched(ids, _BATCH_SIZE):
        expected = set(batch)
        tokens = set()
        for page in client.get_paginator("describe_images").paginate(
            Filters=[{"Name": "image-id", "Values": list(batch)}],
            IncludeDeprecated=True,
            IncludeDisabled=True,
            PaginationConfig={"PageSize": _BATCH_SIZE},
        ):
            if (
                not isinstance(page, Mapping)
                or "Error" in page
                or not isinstance(page.get("Images"), list)
            ):
                raise ValueError("Invalid image page")
            if "NextToken" in page:
                token = page["NextToken"]
                if not isinstance(token, str) or not token or token in tokens:
                    raise ValueError("Invalid image page token")
                tokens.add(token)
            for row in page["Images"]:
                image_id = row.get("ImageId") if isinstance(row, Mapping) else None
                if not isinstance(image_id, str) or image_id not in expected or image_id in found:
                    raise ValueError("Unexpected or duplicate image ID")
                found[image_id] = dict(_image(row), Visible=True)
    return [found.get(image_id, {"ImageId": image_id, "Visible": False}) for image_id in ids]


class Ec2ImagesCollector(Collector):
    service = "ec2-images"
    produces = {INSTANCE_IMAGES: _ACTION}

    def __init__(self, inventory):
        self.inventory = inventory

    def applies_to_region(self, region):
        entry = self.inventory.get(region)
        return entry is not None and entry.status is CollectionStatus.collected

    def collect(self, ctx):
        if ctx.raw_recorder is not None:
            ctx = replace(ctx, raw_recorder=_ImageArchive(ctx.raw_recorder))
        for region in ctx.regions:
            if not self.applies_to_region(region):
                continue
            data = self.inventory[region].data
            resources = data.get("resources") if isinstance(data, Mapping) else None
            if not isinstance(resources, (list, tuple)) or any(
                not isinstance(row, Mapping) for row in resources
            ):
                yield _build_entry(
                    ctx,
                    key=INSTANCE_IMAGES,
                    region=region,
                    status=CollectionStatus.error,
                    data=None,
                    api_calls=_ACTION,
                    code="InstanceInventoryUnavailable",
                    message="Linked instance inventory is unavailable or invalid.",
                )
                continue
            ids = sorted(
                {
                    row["ImageId"]
                    for row in resources
                    if isinstance(row.get("ImageId"), str) and row["ImageId"]
                }
            )
            try:
                data = _read_images(ctx.client("ec2", region), ids) if ids else []
            except Exception as exc:  # noqa: BLE001 - discard the whole regional read and omit raw error text
                yield _build_entry(
                    ctx,
                    key=INSTANCE_IMAGES,
                    region=region,
                    status=CollectionStatus.error,
                    data=None,
                    api_calls=_ACTION,
                    code=_safe_code(error_code(exc)),
                    message="Machine image enumeration could not be completed.",
                )
            else:
                yield _build_entry(
                    ctx,
                    key=INSTANCE_IMAGES,
                    region=region,
                    status=CollectionStatus.collected,
                    data=data,
                    api_calls=_ACTION,
                )
