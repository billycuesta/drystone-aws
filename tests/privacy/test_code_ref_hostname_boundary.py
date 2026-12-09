"""Code calls remain readable without hiding customer hostnames beside delimiters."""

import pytest

from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate
from drystone.privacy.redact import hostname_leaks


@pytest.mark.parametrize(
    "text,host",
    [
        ("db.internal.corp(primary)", "db.internal.corp"),
        ("cache.corp.local[0]", "cache.corp.local"),
        ("app.example.com(x)", "app.example.com"),
        ("app.com(x)", "app.com"),
        ("db.prod.acme(primary)", "db.prod.acme"),
        ("cache.corp.customer[0]", "cache.corp.customer"),
        ("api.prod.io(x)", "api.prod.io"),
        ("email.cliente.es[0]", "email.cliente.es"),
        ("os.prod.acme(x)", "os.prod.acme"),
    ],
)
def test_customer_hosts_before_call_or_index_are_blocked(text: str, host: str) -> None:
    assert Redactor().redact(text) == text.replace(host, "<HOST_1>")
    assert hostname_leaks(text) == (host,)
    with pytest.raises(PrivacyLeakError, match="hostname"):
        privacy_gate(text)


@pytest.mark.parametrize(
    "text",
    [
        "module.func()",
        "obj.attr[0]",
        "drystone.audit.integrity.IntegrityError",
        "self.client.get(",
        "self.session.headers[0]",
    ],
)
def test_code_references_remain_readable(text: str) -> None:
    assert Redactor().redact(text) == text
    assert hostname_leaks(text) == ()
    privacy_gate(text)


@pytest.mark.parametrize(
    "profile,text,expected",
    [
        ("acme-prod", "using profile acme-prod.", "using profile <PROFILE_1>."),
        ("acme-prod", "USING ACME-PROD now", "USING <PROFILE_1> now"),
        ("acme-prod", "profile acme-prod, region", "profile <PROFILE_1>, region"),
        # Distinctive names (separator, digit or 8+ characters) match as substrings.
        ("acme-prod", "pre-acme-prod and acme-prodx", "pre-<PROFILE_1> and <PROFILE_1>x"),
        ("acme_prod", "bucket_acme_prod_logs", "bucket_<PROFILE_1>_logs"),
        ("client42", "myclient42role", "my<PROFILE_1>role"),
        ("production", "myproductionbucket", "my<PROFILE_1>bucket"),
        # Short common words only match as whole words, so ordinary text stays readable.
        ("admin", "administrator and admin.", "administrator and <PROFILE_1>."),
        ("default", "defaults to default", "defaults to <PROFILE_1>"),
    ],
)
def test_local_profile_names_mask_distinctive_names_as_substrings(
    profile: str, text: str, expected: str
) -> None:
    assert Redactor(profiles=[profile]).redact(text) == expected


@pytest.mark.parametrize(
    "text,leaked",
    [
        ("contact bob@acme-prod.io", ("bob", "acme-prod")),
        ("jane.doe@acme-prod.com wrote", ("jane", "acme-prod")),
        ("acme-prod.corp is a host", ("acme-prod",)),
        ("svc.acme-prod.internal.corp(x)", ("svc", "acme-prod")),
        ("db.acme-prod.rds.amazonaws.com", ("db.", "acme-prod")),
    ],
)
def test_distinctive_profile_never_splits_an_email_or_hostname(
    text: str, leaked: tuple[str, ...]
) -> None:
    redacted = Redactor(profiles=["acme-prod"]).redact(text)
    for fragment in leaked:
        assert fragment not in redacted


def test_profile_masking_never_rewrites_existing_placeholders() -> None:
    redacted = Redactor(profiles=["host_1"]).redact("db1.acme-corp.com")
    assert redacted == "<HOST_1>"


def test_profile_with_account_suffix_is_masked_before_the_account_pass() -> None:
    redacted = Redactor(profiles=["acme-prod-123456789012"]).redact(
        "using acme-prod-123456789012 here"
    )
    assert "acme-prod" not in redacted
    assert "123456789012" not in redacted


def test_placeholder_shaped_literal_is_not_shielded_from_profile_masking() -> None:
    redacted = Redactor(profiles=["ACME_PROD"]).redact("literal <ACME_PROD_1> in data")
    assert "ACME_PROD" not in redacted


@pytest.mark.parametrize(
    "profile,text",
    [
        ("production", "see production.py now"),
        ("acme-prod", "run acme-prod.sh now"),
        ("acme-prod", "open acme-prod.md"),
        ("client42", "self.client42.get(x)"),
    ],
)
def test_distinctive_profile_inside_a_host_the_host_pass_keeps_is_still_masked(
    profile: str, text: str
) -> None:
    assert profile not in Redactor(profiles=[profile]).redact(text)
