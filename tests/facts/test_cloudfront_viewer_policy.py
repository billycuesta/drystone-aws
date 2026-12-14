"""Viewer protocol is independent of the minimum TLS certificate setting."""

import pytest

from tests.facts.test_edge_protection import CF, edge_fact, edge_fixture


@pytest.mark.parametrize(
    ("default", "ordered", "expected"),
    [
        ("https-only", ["redirect-to-https"], "encrypted"),
        ("allow-all", ["https-only"], "not_encrypted"),
        ("https-only", ["allow-all"], "not_encrypted"),
        ("redirect-to-https", [], "encrypted"),
        (None, [], "not_checked"),
        ("invalid", [], "not_checked"),
    ],
)
def test_viewer_leg_across_all_behaviors(default, ordered, expected):
    saved = edge_fixture()
    row = saved[CF, "global"][0]
    if default is not None:
        row["DefaultCacheBehavior"] = {"ViewerProtocolPolicy": default}
    row["CacheBehaviors"] = [
        {"PathPattern": f"/{i}/*", "ViewerProtocolPolicy": policy}
        for i, policy in enumerate(ordered)
    ]
    result = next(
        row for row in edge_fact("2.11", saved)["rows"] if row["values"]["resource"] == "edge"
    )
    assert result["values"]["viewer_leg"] == expected
    assert result["values"]["viewer_policies"] == (
        (default, *ordered) if default in ("allow-all", "https-only", "redirect-to-https") else ()
    )
