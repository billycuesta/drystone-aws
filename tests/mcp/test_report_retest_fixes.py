"""Fixes from the independent re-test of the on-demand report (N1 to N7), end to end.

Every test goes through the in-memory MCP client over a synthetic saved project.
"""

import json
import re
import time

import pytest

from tests.mcp.test_report_review_fixes import files, mutate, only_html, unknown_word
from tests.mcp.test_report_tools import create, listing, reports
from tests.report.test_report_data import role, saved_project

OWN = "123456789012"  # account of the synthetic project
OTHER = "999988887777"  # another synthetic account
SEPARATORS = [" ", ".", "_", "\u00a0", "-"]


@pytest.fixture(params=["en", "es"])
def audit(request, tmp_path):
    slug = saved_project(tmp_path, [role("operator", "s3:Get*")], language=request.param)
    return request.param, slug, tmp_path


def leaks(text, account):
    """True if the account id, bare or in any separated form, is still in the text."""
    return account in text or any(form in text for form in forms(account))


# N1 ------------------------------------------------------------------------------------


def forms(account):
    groups = [account[:4], account[4:8], account[8:]]
    for sep in SEPARATORS:
        yield sep.join(groups)
    for sep in SEPARATORS:
        yield sep.join([account[:6], account[6:]])


@pytest.mark.parametrize("account", [OWN, OTHER])
@pytest.mark.parametrize("form_index", range(10))
@pytest.mark.parametrize("where", ["paragraph", "comment"])
def test_masking_covers_separated_forms(audit, account, form_index, where):
    from tests.mcp.test_report_tools import token

    _, slug, root = audit
    form = list(forms(account))[form_index]
    text = f"see {form} now"
    args = {"title": "T", "items": ["5.3"], "mask_accounts": True}
    if where == "paragraph":
        args["free_blocks"] = [{"block": {"type": "paragraph", "text": text}}]
    else:
        args["comments"] = [{"item": "5.3", "text": text, "citations": [token(root, slug)]}]
    create(root, slug, **args)
    html, page, sidecar = only_html(root, slug)
    assert not leaks(page + sidecar, account)
    assert "ACCOUNT_" in page


@pytest.mark.parametrize("name", ["dot123456.789012", "spaced 9999 8888 7777"])
def test_masking_covers_separated_ids_in_item_data(tmp_path, name):
    slug = saved_project(tmp_path, [role(name, "s3:Get*")])
    create(tmp_path, slug, title="T", items=["5.3"], mask_accounts=True)
    _, page, sidecar = only_html(tmp_path, slug)
    assert "123456.789012" not in page and "9999 8888 7777" not in page
    assert not leaks(page + sidecar, OWN) and not leaks(page + sidecar, OTHER)


@pytest.mark.parametrize("sep", [s for s in SEPARATORS if s != "-"])  # hyphen is masked instead
def test_padded_separated_title_is_rejected(audit, sep):
    _, slug, root = audit
    title = "x" * 45 + " " + sep.join(["9999", "8888", "7777"])
    out = create(root, slug, title=title, items=["5.3"], mask_accounts=True)
    assert files(root, slug) == []
    assert "9999" not in out


# N2 ------------------------------------------------------------------------------------

REFERENCE = re.compile(r"evidence:(&lt;ACCOUNT_\d+&gt;)-(\d{8}T\d{12}Z)")


def test_evidence_references_keep_their_time_part_when_masked(audit):
    _, slug, root = audit
    create(root, slug, title="T", items=["5.3"], mask_accounts=True)
    _, page, sidecar = only_html(root, slug)
    references = REFERENCE.findall(page)
    assert references, "the item page holds an evidence reference"
    header = re.search(r"(&lt;ACCOUNT_\d+&gt;)-(\d{8}T\d{12}Z)", page.split("evidence:")[0])
    assert header
    for account, time_part in references:
        assert (account, time_part) == header.groups()
    assert not leaks(page + sidecar, OWN)


def test_default_report_keeps_evidence_reference_traceable_but_masked(audit):
    _, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    _, page, sidecar = only_html(root, slug)
    references = REFERENCE.findall(page)
    assert references
    header = re.search(r"(&lt;ACCOUNT_\d+&gt;)-(\d{8}T\d{12}Z)", page.split("evidence:")[0])
    assert header
    assert all(reference == header.groups() for reference in references)
    assert not leaks(page + sidecar, OWN)


# N3 / N4 -------------------------------------------------------------------------------


def test_year_like_title_is_accepted_when_masked(audit):
    _, slug, root = audit
    create(root, slug, title="Review FY 2025 2026 2027", items=["5.3"], mask_accounts=True)
    assert len(files(root, slug)) == 2
    _, page, sidecar = only_html(root, slug)
    assert "2025 2026 2027" not in page + sidecar


@pytest.mark.parametrize("title", ["Audit 2026-12-11 follow up 2026", "IAM review Q4 2026"])
def test_ordinary_titles_are_accepted_when_masked(audit, title):
    _, slug, root = audit
    create(root, slug, title=title, items=["5.3"], mask_accounts=True)
    assert len(files(root, slug)) == 2


TEXTS = {
    "en": {
        "blocks": "at most 100 free blocks",
        "filter": "at most 200 characters",
        "repeated": "must not be repeated",
        "title": "must not contain an account id",
    },
    "es": {
        "blocks": "como máximo 100 bloques libres",
        "filter": "como máximo 200 caracteres",
        "repeated": "no se pueden repetir",
        "title": "no puede contener un id de cuenta",
    },
}


def test_cap_errors_are_localized(audit):
    language, slug, root = audit
    text = TEXTS[language]
    block = {"block": {"type": "paragraph", "text": "x"}}
    out = create(root, slug, title="T", items=["5.3"], free_blocks=[block] * 101)
    assert text["blocks"] in out
    out = create(root, slug, title="T", items=["5.3"], filters={"identity": "a" * 201})
    assert text["filter"] in out
    out = create(root, slug, title="T", items=["5.3", "5.3"])
    assert text["repeated"] in out
    out = create(root, slug, title="Review 9999 8888 7777", items=["5.3"], mask_accounts=True)
    assert text["title"] in out
    assert files(root, slug) == []


# N5 ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value", ["AKIA\u200bIOSFODNN7EXAMPLE", "ro\u200ble", "a\u202eb", "x\x1b[0m"]
)
def test_filter_values_that_change_under_sanitize_are_rejected(audit, value):
    _, slug, root = audit
    out = create(root, slug, title="T", items=["5.3"], filters={"identity": value})
    assert files(root, slug) == []
    assert "AKIA" not in out


def test_plain_filter_values_still_work(audit):
    _, slug, root = audit
    create(root, slug, title="T", items=["5.3"], filters={"identity": "operator"})
    assert len(files(root, slug)) == 2


# N6 ------------------------------------------------------------------------------------


def test_sidecar_with_unicode_digits_is_unknown(audit):
    language, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    mutate(
        root, slug, lambda d: d.update(date="\u0662\u0660\u0662\u0666-\u0661\u0662-\u0661\u0661")
    )
    assert unknown_word(language) in listing(root, slug)


def test_sidecar_with_fullwidth_item_or_snapshot_is_unknown(audit):
    language, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    mutate(root, slug, lambda d: d["scope"].update(items=["\uff15.\uff13"]))
    assert unknown_word(language) in listing(root, slug)


def test_sidecar_with_fullwidth_snapshot_is_unknown(audit):
    language, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    wide = "\uff11" * 12 + "-20250101T" + "\uff10" * 12 + "Z"
    mutate(root, slug, lambda d: d.update(snapshot_id=wide))
    out = listing(root, slug)
    assert unknown_word(language) in out
    assert "\uff11" not in out


# N7 ------------------------------------------------------------------------------------


def test_planted_sidecar_with_repeated_items_is_unknown_fast(audit):
    language, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    mutate(root, slug, lambda d: d["scope"].update(items=["5.3"] * 3000))
    start = time.monotonic()
    out = listing(root, slug)
    assert time.monotonic() - start < 1
    assert unknown_word(language) in out


def test_planted_sidecar_with_more_items_than_the_catalog_is_unknown_fast(audit):
    language, slug, root = audit
    create(root, slug, title="T", items=["5.3"])
    many = [f"{a}.{b}" for a in range(1, 100) for b in range(1, 200)]
    mutate(root, slug, lambda d: d["scope"].update(items=many))
    start = time.monotonic()
    out = listing(root, slug)
    assert time.monotonic() - start < 1
    assert unknown_word(language) in out


def test_total_free_text_is_capped_before_rendering(audit, monkeypatch):
    from drystone.report import service

    language, slug, root = audit

    def boom(*args, **kwargs):
        raise AssertionError("rendered")

    monkeypatch.setattr(service, "render_report", boom)
    blocks = [{"block": {"type": "paragraph", "text": "a" * 3900}} for _ in range(100)]
    out = create(root, slug, title="T", items=["5.3"], free_blocks=blocks)
    assert files(root, slug) == []
    assert ("too large" if language == "en" else "demasiado grande") in out
    assert json.dumps(out)  # a plain string answer
    assert reports(root, slug).exists() is False or not any(reports(root, slug).iterdir())
