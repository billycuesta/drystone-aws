"""Account masking and credential handling of report_create, end to end over the saved HTML."""

import json
import re

import pytest

from tests.mcp.test_report_tools import create, listing, reports, token
from tests.report.test_report_data import AUTH, role, saved_project  # noqa: F401

ACCOUNT = re.compile(r"(?<![A-Za-z0-9])(?:\d{12}|\d{4}-\d{4}-\d{4})(?![A-Za-z0-9])")
SECRET = "AKIAIOSFODNN7EXAMPLE"  # synthetic credential marker found in evidence
TYPED = "AKIAABCDEFGHIJKLMNOP"  # synthetic credential typed by the agent  # gitleaks:allow
DATA_ID = "123456789012"  # account of the fixture role ARN (item data)
ARN_ID = "210987654321"
COMMENT_ID = "111122223333"
TITLE_ID = "444455556666"
FREE_ID = "555566667777"
ALL_IDS = (DATA_ID, ARN_ID, COMMENT_ID, TITLE_ID, FREE_ID)


@pytest.fixture(params=["en", "es"])
def audit(request, tmp_path):
    partner = f"arn:aws:iam::{ARN_ID}:role/partner"
    roles = [
        role(f"deploy-{SECRET}", "s3:Get*"),
        role("operator", "sts:AssumeRole", "s3:Get*"),
    ]
    roles[1]["RolePolicyList"][0]["PolicyDocument"]["Statement"][0]["Resource"] = partner
    slug = saved_project(tmp_path, roles, language=request.param)
    return request.param, slug, tmp_path


def request(root, slug, **extra):
    comments = [
        {
            "item": "5.3",
            "text": f"Role in account {COMMENT_ID} reads buckets.",
            "citations": [token(root, slug)],
        }
    ]
    free = [{"block": {"type": "paragraph", "text": f"Scope covers account {FREE_ID}."}}]
    return {
        "title": f"Review of {TITLE_ID}",
        "items": ["5.3"],
        "comments": comments,
        "free_blocks": free,
    } | extra


def only_report(root, slug):
    (html,) = reports(root, slug).glob("*.html")
    return html, html.read_text(encoding="utf-8"), html.with_suffix(".json").read_text("utf-8")


def test_default_report_masks_ids_and_never_the_credential(audit):
    _, slug, root = audit
    out = create(root, slug, **request(root, slug))
    html, page, sidecar = only_report(root, slug)
    assert not ACCOUNT.findall(page + sidecar + out + html.name)
    for account in ALL_IDS:
        assert account not in page + sidecar + out + html.name
    assert SECRET not in page + sidecar + out
    assert json.loads(sidecar)["masked"] is True


def test_masked_report_has_no_account_id_anywhere(audit):
    _, slug, root = audit
    out = create(root, slug, **request(root, slug, mask_accounts=True))
    html, page, sidecar = only_report(root, slug)
    assert not ACCOUNT.findall(page), ACCOUNT.findall(page)
    assert not ACCOUNT.findall(sidecar)
    assert not ACCOUNT.findall(html.name)
    assert not ACCOUNT.findall(out)
    for account in ALL_IDS:
        assert account not in page + sidecar + out + html.name
    assert SECRET not in page + sidecar + out
    assert "operator" in page
    assert json.loads(sidecar)["masked"] is True


def test_masked_form_is_consistent_across_the_document(audit):
    _, slug, root = audit
    create(root, slug, **request(root, slug, mask_accounts=True))
    _, page, _ = only_report(root, slug)
    forms = set(re.findall(r"&lt;ACCOUNT_\d+&gt;", page))
    assert len(forms) >= 1  # audited account uses one stable placeholder; foreign ids use aliases
    # the account of the item data appears in several rows and always has the same form
    assert any(page.count(form) >= 2 for form in forms)


def test_header_says_every_report_is_masked(audit):
    language, slug, root = audit
    create(root, slug, title="Plain", items=["5.3"])
    create(root, slug, title="Hidden", items=["5.3"], mask_accounts=True)
    hidden, plain = sorted(reports(root, slug).glob("*.html"), key=lambda p: p.name)
    marker = "Account ids masked" if language == "en" else "Cuentas enmascaradas"
    assert marker in hidden.read_text(encoding="utf-8")
    assert marker in plain.read_text(encoding="utf-8")


def test_summary_never_holds_an_account_id_even_without_the_option(audit):
    _, slug, root = audit
    out = create(root, slug, **request(root, slug))
    html, _, _ = only_report(root, slug)
    assert not ACCOUNT.findall(out)
    assert not ACCOUNT.findall(html.name)
    assert SECRET not in out


@pytest.mark.parametrize("mask", [False, True])
@pytest.mark.parametrize("where", ["title", "comment", "paragraph", "notice", "evidence"])
def test_credential_typed_by_the_agent_is_rejected_and_nothing_is_written(audit, mask, where):
    _, slug, root = audit
    args = request(root, slug, mask_accounts=mask)
    if where == "title":
        args["title"] = f"Key {TYPED}"
    elif where == "comment":
        args["comments"][0]["text"] = f"Uses {TYPED} to read."
    else:
        block = {
            "paragraph": {"type": "paragraph", "text": f"aws_secret_access_key={TYPED}"},
            "notice": {"type": "notice", "level": "info", "text": f"token {TYPED}"},
            "evidence": {"type": "evidence", "items": [f"found {TYPED}"]},
        }[where]
        args["free_blocks"] = [{"block": block}]
    out = create(root, slug, **args)
    assert TYPED not in out
    assert not reports(root, slug).exists() or not list(reports(root, slug).iterdir())


def test_toggling_the_option_does_not_change_the_outdated_state(audit):
    _, slug, root = audit
    create(root, slug, title="Plain", items=["5.3"])
    create(root, slug, title="Hidden", items=["5.3"], mask_accounts=True)
    sidecars = [
        json.loads(p.read_text("utf-8")) for p in sorted(reports(root, slug).glob("*.json"))
    ]
    assert len({s["content_hash"] for s in sidecars}) == 1
    out = listing(root, slug)
    assert "outdated" not in out and "desactualizado" not in out
    assert out.count("current") + out.count("vigente") == 2


def test_list_marks_every_report_masked(audit):
    language, slug, root = audit
    create(root, slug, title="Plain", items=["5.3"])
    create(root, slug, title="Hidden", items=["5.3"], mask_accounts=True)
    lines = [line for line in listing(root, slug).splitlines() if line.startswith("- ")]
    marker = "masked" if language == "en" else "enmascarado"
    marked = [line for line in lines if marker in line]
    assert len(lines) == 2 and len(marked) == 2
    assert any("hidden" in line for line in marked)


def test_reports_use_stable_foreign_aliases_and_no_emails_by_default(audit):
    language, slug, root = audit
    email = "contact@example.invalid"
    args = request(root, slug)
    args["comments"][0]["text"] += f" Contact {email}."
    args["free_blocks"][0]["block"]["text"] += f" Contact {email}."
    create(root, slug, **args)
    html, page, sidecar = only_report(root, slug)
    alias = "cuenta externa" if language == "es" else "external account"
    assert alias in page
    assert email not in page + sidecar + html.name
    assert not ACCOUNT.findall(page + sidecar + html.name)


def test_placeholders_are_escaped_in_the_html(audit):
    _, slug, root = audit
    create(root, slug, **request(root, slug, mask_accounts=True))
    _, page, _ = only_report(root, slug)
    assert "<ACCOUNT" not in page
    assert "&lt;ACCOUNT_" in page


def test_masked_report_still_goes_outdated_and_lists_no_id(audit):
    from tests.mcp.test_report_tools import accept_finding

    _, slug, root = audit
    create(root, slug, **request(root, slug, mask_accounts=True))
    before = listing(root, slug)
    assert not ACCOUNT.findall(before)
    assert "outdated" not in before and "desactualizado" not in before
    accept_finding(root, slug)
    after = listing(root, slug)
    assert "outdated" in after or "desactualizado" in after
    assert not ACCOUNT.findall(after)
