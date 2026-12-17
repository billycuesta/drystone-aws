import re

import pytest

from drystone.mcp.i18n import engine_text
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import buckets, review
from tests.mcp.test_reading import AUTH, call_tool, entry
from tests.mcp.test_store_access_routes import editor, statement
from tests.project.test_project_store import make_project


def test_grouped_view_reports_non_identity_item_in_both_languages(tmp_path):
    for language in ("en", "es"):
        project = make_project(language=language)
        base = tmp_path / language
        create_project(project, base=base)
        output = call_tool(
            base, project.slug, "grouped_identities", item_ids=["1.6", "5.9", "5.10", "7.5"]
        )
        assert "1.6" in output
        assert ("not applicable" if language == "en" else "no aplica") in output.lower()
        assert "5.9" in output and "5.10" in output and "7.5" in output
        assert "Limit" in output or "Límite" in output


def test_grouped_view_pages_saved_identities_with_citations(tmp_path):
    bucket = "synthetic-store"
    users = [
        editor(f"reader-{n:03}", statement("s3:GetObject", f"arn:aws:s3:::{bucket}/*"))
        for n in range(75)
    ]
    _, _, tool, _ = review(
        tmp_path,
        "en",
        [buckets(bucket)],
        full=[
            entry(
                AUTH,
                "global",
                {
                    "UserDetailList": users,
                    "RoleDetailList": [],
                    "GroupDetailList": [],
                    "Policies": [],
                },
            )
        ],
    )
    first = tool("grouped_identities", item_ids=["7.5"], page=1)
    assert "Distinct identities: 75" in first
    assert "Limits:" in first
    second = tool("grouped_identities", item_ids=["7.5"], page=2, detail=True)
    assert "reader-" in second
    assert "7.5" in second
    assert "[[evidence:" in second
    assert "Page 2" in second
    combined = tool("grouped_identities", item_ids=["5.9", "5.10", "7.5"], page=1)
    assert "Distinct identities:" in combined
    assert "5.9:" in combined and "5.10:" in combined and "7.5:" in combined


def _shared_identity_review(tmp_path, language):
    bucket = "synthetic-store"
    users = [
        editor(
            "shared-admin",
            statement("s3:GetObject", f"arn:aws:s3:::{bucket}/*"),
            statement("cloudtrail:StopLogging"),
        ),
        editor("reader-only", statement("s3:GetObject", f"arn:aws:s3:::{bucket}/*")),
    ]
    _, _, tool, _ = review(
        tmp_path,
        language,
        [buckets(bucket)],
        full=[
            entry(
                AUTH,
                "global",
                {"UserDetailList": users, "RoleDetailList": [], "GroupDetailList": []},
            )
        ],
    )
    return tool


def _all_pages(tool, item_ids, **kwargs):
    first = tool("grouped_identities", item_ids=item_ids, page=1, **kwargs)
    total = int(re.search(r"(?:Page|Página) 1 (?:of|de) (\d+)", first)[1])
    rest = [
        tool("grouped_identities", item_ids=item_ids, page=n, **kwargs) for n in range(2, total + 1)
    ]
    return "\n".join([first, *rest])


def test_identity_has_one_form_across_items(tmp_path):
    tool = _shared_identity_review(tmp_path, "en")
    output = _all_pages(tool, ["5.9", "7.5"], detail=True)
    # 5.9 keys rows as kind/name; 7.5 returns IAM ARNs. Both must merge into one row.
    assert output.count("user/shared-admin") == 1
    assert "user/shared-admin | 5.9, 7.5" in output
    assert "user/reader-only | 7.5" in output
    assert "arn:aws:iam" not in output


@pytest.mark.parametrize("language", ["en", "es"])
def test_default_grouped_view_withholds_names(tmp_path, language):
    tool = _shared_identity_review(tmp_path, language)
    default = _all_pages(tool, ["5.9", "7.5"])
    for name in ("shared-admin", "reader-only", "synthetic-store"):
        assert name not in default
    assert "arn:aws:iam" not in default
    assert "user/[name 1] | 7.5" in default
    assert "user/[name 2] | 5.9, 7.5" in default
    assert engine_text("facts.names.withheld", language) in default
    assert engine_text("facts.names.requested", language) not in default

    detail = _all_pages(tool, ["5.9", "7.5"], detail=True)
    assert "user/shared-admin | 5.9, 7.5" in detail
    assert engine_text("facts.names.requested", language) in detail


def test_not_applicable_items_are_marked_in_default_mode(tmp_path):
    tool = _shared_identity_review(tmp_path, "en")
    output = _all_pages(tool, ["1.6", "7.5"])
    assert "1.6: not applicable" in output
    assert "user/[name 1] | 7.5" in output
