import json
from urllib.parse import parse_qs

import pytest
from botocore.awsrequest import AWSResponse

from drystone.collect.aws.ec2 import Ec2Collector
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_s3_destinations import Body

KEY = "ec2/launch_templates"
REGION = "eu-west-1"


@pytest.mark.parametrize("second_page", ["ok", "error", "invalid"])
def test_template_capture_projects_metadata_and_version_selectors(tmp_path, session, second_page):
    ec2 = session.client("ec2", region_name=REGION)
    calls = []

    def reply(request, **_):
        params = parse_qs(request.body)
        action = params["Action"][0]
        token = params.get("NextToken", [None])[0]
        calls.append((action, token))
        status = 200
        if action == "DescribeLaunchTemplates" and token is None:
            body = """<launchTemplates><item><launchTemplateId>lt-app</launchTemplateId>
              <launchTemplateName>app</launchTemplateName><defaultVersionNumber>2</defaultVersionNumber>
              <latestVersionNumber>3</latestVersionNumber><createdBy>DO_NOT_PERSIST</createdBy>
              </item></launchTemplates><nextToken>templates-next</nextToken>"""
        elif action == "DescribeLaunchTemplates":
            body = "<launchTemplates/>"
        elif token is None:
            assert params["LaunchTemplateId"] == ["lt-app"]
            body = """<launchTemplateVersionSet><item><versionNumber>2</versionNumber>
              <versionDescription>DO_NOT_PERSIST</versionDescription>
              <launchTemplateData><userData>DO_NOT_PERSIST</userData><metadataOptions>
              <httpTokens>optional</httpTokens><httpEndpoint>enabled</httpEndpoint>
              <httpPutResponseHopLimit>3</httpPutResponseHopLimit><httpProtocolIpv6>enabled</httpProtocolIpv6>
              </metadataOptions></launchTemplateData></item></launchTemplateVersionSet>
              <nextToken>versions-next</nextToken>"""
        elif second_page == "error":
            status = 400
            body = (
                "<Errors><Error><Code>InternalError</Code>"
                "<Message>DO_NOT_PERSIST</Message></Error></Errors>"
            )
        elif second_page == "invalid":
            body = "<requestId>missing-result</requestId>"
        else:
            body = """<launchTemplateVersionSet><item><versionNumber>3</versionNumber>
              <launchTemplateData><metadataOptions><httpTokens>required</httpTokens>
              </metadataOptions></launchTemplateData></item></launchTemplateVersionSet>"""
        return AWSResponse(
            request.url, status, {}, Body(f"<{action}Response>{body}</{action}Response>".encode())
        )

    def inject_bad_types(parsed, **_):
        if calls[-1] != ("DescribeLaunchTemplateVersions", "versions-next") or second_page != "ok":
            return
        parsed["LaunchTemplateVersions"][0]["LaunchTemplateData"]["MetadataOptions"].update(
            HttpEndpoint=["enabled"], HttpPutResponseHopLimit=True
        )

    ec2.meta.events.register("before-send", reply)
    ec2.meta.events.register_first(
        "after-call.ec2.DescribeLaunchTemplateVersions", inject_bad_types
    )
    ctx, _ = context({("ec2", REGION): ec2}, (REGION,))
    result = take_snapshot(tmp_path, ctx, collectors=[Ec2Collector()])
    snapshot = tmp_path / "snapshots" / result.name
    saved = _saved(snapshot, KEY, REGION)
    raw_templates = _archive(snapshot, "ec2", "DescribeLaunchTemplates", REGION)
    raw_versions = _archive(snapshot, "ec2", "DescribeLaunchTemplateVersions", REGION)
    first_template = {
        "LaunchTemplateId": "lt-app",
        "LaunchTemplateName": "app",
        "DefaultVersionNumber": 2,
        "LatestVersionNumber": 3,
    }
    version_two = {
        "VersionNumber": 2,
        "LaunchTemplateData": {
            "MetadataOptions": {
                "HttpTokens": "optional",
                "HttpEndpoint": "enabled",
                "HttpPutResponseHopLimit": 3,
            }
        },
    }
    assert raw_templates[0]["response"] == {
        "LaunchTemplates": [first_template],
        "NextToken": "templates-next",
    }
    assert raw_versions[0]["response"] == {
        "LaunchTemplateVersions": [version_two],
        "NextToken": "versions-next",
    }
    assert "DO_NOT_PERSIST" not in json.dumps([saved, raw_templates, raw_versions])
    assert calls[:3] == [
        ("DescribeLaunchTemplates", None),
        ("DescribeLaunchTemplateVersions", None),
        ("DescribeLaunchTemplateVersions", "versions-next"),
    ]
    if second_page != "ok":
        assert saved["status"] == "error" and saved["data"] is None
        return
    version_three = {
        "VersionNumber": 3,
        "LaunchTemplateData": {"MetadataOptions": {"HttpTokens": "required"}},
    }
    assert calls[3:] == [("DescribeLaunchTemplates", "templates-next")]
    assert raw_versions[1]["response"] == {"LaunchTemplateVersions": [version_three]}
    assert saved["status"] == "collected"
    assert saved["data"] == [dict(first_template, Versions=[version_two, version_three])]
