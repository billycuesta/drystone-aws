"""Exercise the KMS aliases evidence over stubbed AWS HTTP, including failed pages."""

import json

import pytest
from botocore.config import Config

from drystone.collect.aws import default_collectors
from drystone.project.snapshots import take_snapshot
from tests.collect.aws.test_data_access_metadata import EAST, _archive, _saved
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response

KEY = "kms/aliases"
KEY_ID = "00000000-0000-4000-8000-000000000001"
ALIAS, UNBOUND = "alias/example-store", "alias/aws/s3"
MARKER = "private-free-text-must-not-be-saved"


def capture(tmp_path, session, mode):
    seen = []

    def reply(request, **_):
        params = json.loads(request.body)
        seen.append((request.headers["X-Amz-Target"].decode().split(".")[-1], params))
        status = 200
        if mode == "empty":
            payload = {"Aliases": []}
        elif not params:
            payload = {
                "Aliases": [
                    {
                        "AliasName": ALIAS,
                        "TargetKeyId": KEY_ID,
                        "Description": MARKER,
                        "LastUpdatedDate": 1700000000,
                    }
                ],
                "Truncated": True,
                "NextMarker": MARKER,
            }
        else:
            assert params == {"Marker": MARKER}
            payload = {"Aliases": [{"AliasName": UNBOUND, "TargetKeyId": {"junk": MARKER}}]}
            if mode == "denied":
                status, payload = 400, {"__type": "AccessDeniedException", "message": MARKER}
            elif mode == "invalid":
                payload = {"Aliases": {"wrong": MARKER}}
            elif mode == "bad_alias":
                payload = {"Aliases": [{"AliasName": MARKER}]}
            elif mode == "bad_marker":
                payload.update(Truncated=True)
            elif mode == "repeat_marker":
                payload.update(Truncated=True, NextMarker=MARKER)
            elif mode == "repeat_alias":
                payload = {"Aliases": [{"AliasName": ALIAS}]}
        return response(request, json.dumps(payload), status)

    client = session.client("kms", region_name=EAST, config=Config(retries={"max_attempts": 0}))
    client.meta.events.register("before-send", reply)
    ctx, _ = context({("kms", EAST): client}, (EAST,))
    owners = [collector for collector in default_collectors() if KEY in collector.produces]
    assert len(owners) == 1, "missing KMS aliases collector"
    assert owners[0].produces == {KEY: ("kms:ListAliases",)}
    result = take_snapshot(tmp_path, ctx, collectors=owners)
    root = tmp_path / "snapshots" / result.name
    return root, seen, _saved(root, KEY, EAST)


@pytest.mark.parametrize(
    "mode",
    [
        "ok",
        "empty",
        "denied",
        "invalid",
        "bad_alias",
        "bad_marker",
        "repeat_marker",
        "repeat_alias",
    ],
)
def test_aliases_are_closed_regional_evidence(tmp_path, session, mode):
    root, seen, saved = capture(tmp_path, session, mode)
    raw = _archive(root, "kms", "ListAliases", EAST)
    assert MARKER not in json.dumps([raw, saved])
    assert seen == [("ListAliases", {})] + (
        [] if mode == "empty" else [("ListAliases", {"Marker": MARKER})]
    )
    assert saved["api_calls"] == ["kms:ListAliases"]
    if mode in {"ok", "empty"}:
        assert saved["status"] == "collected"
        assert saved["data"] == (
            [{"AliasName": ALIAS, "TargetKeyId": KEY_ID}, {"AliasName": UNBOUND}]
            if mode == "ok"
            else []
        )
    else:
        assert saved["status"] == ("access_denied" if mode == "denied" else "error")
        assert saved["data"] is None
