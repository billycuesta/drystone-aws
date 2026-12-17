"""Default and detail mode of a permissions fact count the same identities and rows.

Found in the integration run: the summary took identity keys from the raw saved entries and from
the withheld fact rows. In default mode the two forms differed, so one role was listed twice and
"Totals: identities" doubled. Only the names may differ between the two modes.
"""

import json
import re

import pytest

from drystone.mcp.reading import _withhold_names
from tests.mcp.test_data_access_size import ITEM, _large_review

ROW = re.compile(r"^(Identity|Policy) ", re.MULTILINE)
TOTALS = re.compile(r"^Totals: [^\n]*", re.MULTILINE)


def _shape(output):
    return TOTALS.findall(output), len(ROW.findall(output))


@pytest.mark.parametrize("item", [ITEM, "5.3"])
def test_default_and_detail_mode_count_the_same_identities_and_rows(tmp_path, item):
    call = _large_review(tmp_path, "en", 5)

    default = call("phase_facts", item_id=item)
    detail = call("phase_facts", item_id=item, detail=True)

    assert _shape(default) == _shape(detail)
    assert _shape(default)[0], "the summary must carry a Totals line"


def test_one_role_is_listed_once_in_default_mode(tmp_path):
    call = _large_review(tmp_path, "en", 5)

    default = call("phase_facts", item_id=ITEM)

    # direct-reader and both-routes are two roles; each has one row, not one per name form.
    assert len(re.findall(r"^Identity ", default, re.MULTILINE)) == len(
        re.findall(r"^Identity ", call("phase_facts", item_id=ITEM, detail=True), re.MULTILINE)
    )


def test_aws_managed_arn_does_not_absorb_a_following_customer_arn():
    fact = {
        "p": "arn:aws:iam::aws:policy/ReadOnlyAccess:arn:aws:iam::123456789012:policy/ScopedReports"
    }
    out = json.dumps(_withhold_names(fact))
    assert "arn:aws:iam::aws:policy/ReadOnlyAccess" in out
    assert "ScopedReports" not in out


@pytest.mark.parametrize(
    "joined",
    [
        "arn:aws:iam::aws:policy/arn:aws:iam::123456789012:policy/ScopedReports",
        "arn:aws:iam::aws:policy/Fooarn:aws:iam::123456789012:policy/ScopedReports",
    ],
)
def test_aws_managed_prefix_does_not_hide_an_embedded_customer_arn(joined):
    out = json.dumps(_withhold_names({"p": joined}))
    assert "ScopedReports" not in out
    assert "123456789012:policy" not in out


def test_aws_managed_policy_name_stays_visible_and_customer_policy_is_withheld():
    # A customer policy named like an AWS one puts that name in the withheld set; the AWS ARN
    # must keep its name, while the customer ARN is removed.
    fact = {
        "matching_statements": [{"policy": "arn:aws:iam::aws:policy/ReadOnlyAccess"}],
        "assignments": [
            {"policy": "arn:aws:iam::123456789012:policy/ScopedReports"},
            {"policy": "arn:aws:iam::123456789012:policy/ReadOnlyAccess"},
        ],
    }
    out = json.dumps(_withhold_names(fact))
    assert "arn:aws:iam::aws:policy/ReadOnlyAccess" in out
    assert "ScopedReports" not in out
    assert "[ARN withheld]" in out
