import json
from datetime import timedelta
from urllib.parse import parse_qs

import pytest
from botocore.awsrequest import AWSResponse

from drystone.project.snapshots import retry_snapshot, take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_s3_destinations import Body
from tests.mcp.test_reading import NOW, entry, make_project, save_full_snapshot

KEY = "ec2/instance_images"
INVENTORY = "inventory/ec2_instances"
REGION = "eu-west-1"


@pytest.mark.parametrize("second_page", ["ok", "error", "invalid"])
def test_linked_image_collection_projects_every_page_or_invalidates_region(
    tmp_path, session, second_page
):
    ids = [f"ami-{i:017x}" for i in range(101)]
    resources = [{"ImageId": image} for image in [*ids, ids[0]]]
    project = make_project(regions=(REGION,))
    linked = save_full_snapshot(
        tmp_path,
        project,
        [entry(INVENTORY, REGION, {"resources": resources, "count": len(resources)})],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    ec2 = session.client("ec2", region_name=REGION)
    requests = []

    def reply(request, **_):
        params = parse_qs(request.body)
        requests.append(params)
        assert params["Action"] == ["DescribeImages"]
        status = 200
        if len(requests) == 1:
            body = f"""<imagesSet><item><imageId>{ids[0]}</imageId>
              <imageOwnerId>123456789012</imageOwnerId><imageOwnerAlias>aws-marketplace</imageOwnerAlias>
              <isPublic>true</isPublic><creationDate>2024-01-03T02:00:00+02:00</creationDate>
              <productCodes><item><productCode>PRIVATE_CODE</productCode><type>marketplace</type></item></productCodes>
              <name>DO_NOT_PERSIST</name><description>DO_NOT_PERSIST</description>
              <blockDeviceMapping><item><ebs><snapshotId>snap-private</snapshotId></ebs></item></blockDeviceMapping>
              <tagSet><item><key>secret</key><value>DO_NOT_PERSIST</value></item></tagSet>
              </item></imagesSet><nextToken>page-2</nextToken>"""
        elif len(requests) == 2 and second_page == "error":
            status = 400
            body = (
                "<Errors><Error><Code>InternalError</Code>"
                "<Message>DO_NOT_PERSIST</Message></Error></Errors>"
            )
        elif len(requests) == 2 and second_page == "invalid":
            body = "<requestId>missing-result</requestId>"
        elif len(requests) == 2:
            body = (
                f"<imagesSet><item><imageId>{ids[1]}</imageId>"
                "<isPublic>false</isPublic></item></imagesSet>"
            )
        else:
            body = "<imagesSet/>"
        return AWSResponse(
            request.url,
            status,
            {},
            Body(f"<DescribeImagesResponse>{body}</DescribeImagesResponse>".encode()),
        )

    def inject_bad_types(parsed, **_):
        if len(requests) == 2 and second_page == "ok":
            parsed["Images"][0].update(CreationDate=123, OwnerId=[], ProductCodes=[{}])

    ec2.meta.events.register("before-send", reply)
    ec2.meta.events.register_first("after-call.ec2.DescribeImages", inject_bad_types)
    ctx, _ = context({("ec2", REGION): ec2}, (REGION,))
    result = take_snapshot(tmp_path, ctx, collectors=(), inventory_snapshot=linked)
    snapshot = tmp_path / "snapshots" / result.name
    saved = _saved(snapshot, KEY, REGION)
    raw = _archive(snapshot, "ec2", "DescribeImages", REGION)
    assert saved["api_calls"] == ["ec2:DescribeImages"]
    assert requests[1]["NextToken"] == ["page-2"]
    for params in requests[:2]:
        assert params["Filter.1.Name"] == ["image-id"]
        assert [v[0] for k, v in params.items() if k.startswith("Filter.1.Value.")] == ids[:100]
    serialized = json.dumps([saved, raw])
    assert all(
        value not in serialized for value in ("DO_NOT_PERSIST", "PRIVATE_CODE", "snap-private")
    )
    if second_page != "ok":
        assert saved["status"] == "error" and saved["data"] is None
        retried = retry_snapshot(tmp_path, result.name, ctx)
        [evidence] = retried.snapshot.entries
        assert evidence.status == "collected"
        assert len(evidence.data) == len(ids)
        assert all(
            row == {"ImageId": image, "Visible": False}
            for row, image in zip(evidence.data, ids, strict=True)
        )
        return
    assert len(requests) == 3
    assert requests[2]["Filter.1.Value.1"] == [ids[-1]]
    assert saved["status"] == "collected"
    public = {
        "ImageId": ids[0],
        "CreationDate": "2024-01-03T00:00:00Z",
        "OwnerId": "123456789012",
        "ImageOwnerAlias": "aws-marketplace",
        "Public": True,
        "Marketplace": True,
    }
    assert raw[0]["response"] == {"Images": [public]}
    assert raw[1]["response"] == {"Images": [{"ImageId": ids[1], "Public": False}]}
    assert saved["data"][:2] == [
        dict(public, Visible=True),
        {"ImageId": ids[1], "Visible": True, "Public": False},
    ]
    assert saved["data"][2:] == [{"ImageId": image, "Visible": False} for image in ids[2:]]


def test_image_collection_only_runs_in_regions_with_collected_instance_inventory(tmp_path):
    empty, denied, absent = REGION, "eu-west-2", "eu-west-3"
    regions = (empty, denied, absent)
    project = make_project(regions=regions)
    linked = save_full_snapshot(
        tmp_path,
        project,
        [
            entry(INVENTORY, empty, {"resources": [{"InstanceId": "i-legacy"}], "count": 1}),
            entry(INVENTORY, denied, None, status="access_denied"),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    ctx, fake_session = context({}, regions)
    result = take_snapshot(tmp_path, ctx, collectors=(), inventory_snapshot=linked)
    assert not fake_session.calls
    [images] = result.snapshot.entries
    assert (images.key, images.region, images.status) == (KEY, empty, "collected")
    assert images.data == ()
