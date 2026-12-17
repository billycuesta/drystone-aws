"""Unchanged KMS HTTP paginators feed the closed 7.4 review, including per-key failures."""

import json
from dataclasses import replace

import pytest
from botocore.config import Config

from drystone.collect.aws.kms import KmsCollector
from drystone.collect.base import run_collectors
from drystone.logbook.store import read_logbook
from tests.collect.aws.test_inventory import context
from tests.collect.aws.test_public_storage import response
from tests.mcp.test_key_inventory import ACCOUNT, EAST, arn, key_id
from tests.mcp.test_key_policies import EXTERNAL, GRANT_ID, GRANTS, SENTINEL, open_review, stmt
from tests.mcp.test_reading import NOW, unalias
from tests.mcp.test_workload_inventory import data_rows, pages


@pytest.mark.parametrize("second_page", ["ok", "denied", "invalid"])
def test_7_4_consumes_the_existing_paginated_http_capture(tmp_path, session, second_page):
    seen = []
    first, second = key_id(1), key_id(2)
    grant = {
        "GrantId": GRANT_ID,
        "GranteePrincipal": f"arn:aws:iam::{EXTERNAL}:role/example-consumer",
        "Operations": ["CreateGrant"],
        "Name": SENTINEL,
    }

    def reply(request, **_):
        operation = request.headers["X-Amz-Target"].decode().split(".")[-1]
        params = json.loads(request.body)
        seen.append((operation, params))
        key = params.get("KeyId")
        if operation == "ListKeys":
            value = {"Keys": [{"KeyId": key_id(n), "KeyArn": arn(n)} for n in (1, 2)]}
        elif operation == "DescribeKey":
            value = {
                "KeyMetadata": {
                    "KeyId": key,
                    "Arn": arn(1 if key == first else 2),
                    "Description": SENTINEL,
                    "KeyState": "Enabled",
                    "KeyManager": "CUSTOMER",
                    "Origin": "EXTERNAL",
                    "KeySpec": "SYMMETRIC_DEFAULT",
                }
            }
        elif operation == "ListKeyPolicies":
            value = {"PolicyNames": ["default"]}
        elif operation == "GetKeyPolicy":
            value = {"Policy": json.dumps({"Statement": stmt({"AWS": ACCOUNT}, "kms:*")})}
        else:
            assert operation == "ListGrants"
            if key == second:
                value = {"Grants": []}
            elif "Marker" not in params:
                value = {"Grants": [grant], "Truncated": True, "NextMarker": "page-two"}
            elif second_page == "denied":
                return response(
                    request,
                    json.dumps({"__type": "AccessDeniedException", "message": SENTINEL}),
                    400,
                )
            elif second_page == "invalid":
                value = {"Grants": [{"GrantId": "not a grant identifier", "Name": SENTINEL}]}
            else:
                value = {
                    "Grants": [
                        dict(
                            grant,
                            GrantId="b" * 64,
                            Operations=["Decrypt"],
                            Constraints={"EncryptionContextSubset": {SENTINEL: SENTINEL}},
                        )
                    ]
                }
        return response(request, json.dumps(value), 200)

    client = session.client("kms", region_name=EAST, config=Config(retries={"max_attempts": 0}))
    client.meta.events.register("before-send", reply)
    ctx, _ = context({("kms", EAST): client}, (EAST,))
    snapshot = run_collectors(replace(ctx, account_id=ACCOUNT, clock=lambda: NOW), [KmsCollector()])
    assert seen == [
        ("ListKeys", {}),
        ("DescribeKey", {"KeyId": first}),
        ("DescribeKey", {"KeyId": second}),
        ("ListKeyPolicies", {"KeyId": first}),
        ("GetKeyPolicy", {"KeyId": first, "PolicyName": "default"}),
        ("ListKeyPolicies", {"KeyId": second}),
        ("GetKeyPolicy", {"KeyId": second, "PolicyName": "default"}),
        ("ListGrants", {"KeyId": first}),
        ("ListGrants", {"KeyId": first, "Marker": "page-two"}),
        ("ListGrants", {"KeyId": second}),
    ]
    directory, name, tool, read = open_review(tmp_path, "en", snapshot.entries)
    first_page, *details = pages(read)
    output = unalias("\n".join(details), name.split("-", 1)[0])
    grant_rows = data_rows(output, "Grant")
    assert len(grant_rows) == {"ok": 2, "invalid": 1, "denied": 0}[second_page]
    assert SENTINEL not in first_page + output
    assert all(f"{name}/{GRANTS}@{EAST}" in row for row in grant_rows)
    if second_page == "denied":
        assert "Access denied" in first_page and GRANTS in first_page
    else:
        assert "unconstrained grant delegation" in output
        if second_page == "invalid":
            assert "Partial evidence" in first_page and GRANTS in first_page
    tool("phase_start", phase_id=7)
    findings = [r.entry for r in read_logbook(directory).by_type("proposed_finding")]
    if second_page == "denied":
        assert findings == []
    else:
        (finding,) = findings
        assert finding.severity == "medium" and EXTERNAL in finding.description
        assert {citation.key for citation in finding.citations} == {"kms/keys", GRANTS}
