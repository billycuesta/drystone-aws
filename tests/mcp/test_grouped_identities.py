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
    second = tool("grouped_identities", item_ids=["7.5"], page=2)
    assert "reader-" in second
    assert "7.5" in second
    assert "[[evidence:" in second
    assert "Page 2" in second
    combined = tool("grouped_identities", item_ids=["5.9", "5.10", "7.5"], page=1)
    assert "Distinct identities:" in combined
    assert "5.9:" in combined and "5.10:" in combined and "7.5:" in combined
