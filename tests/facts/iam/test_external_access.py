import json
from datetime import UTC, datetime
from types import MappingProxyType
from urllib.parse import quote

import pytest

from drystone.core.evidence import EvidenceEntry

AUTH = "iam/authorization_details"
PROVIDERS = "iam/identity_providers"
LOCAL = "111111111111"
EXTERNAL = "222222222222"
OIDC = f"arn:aws:iam::{LOCAL}:oidc-provider/ci.example.test"


def _entry(key, data, *, status="collected"):
    return EvidenceEntry(
        key=key,
        data=data,
        status=status,
        region="global",
        collected_at=datetime(2026, 11, 28, tzinfo=UTC),
        api_calls=("iam:GetAccountAuthorizationDetails",),
        **(
            {"error_code": "AccessDenied", "error_message": "Denied"}
            if status != "collected"
            else {}
        ),
    )


def _role(name, *statements):
    return {
        "RoleName": name,
        "Arn": f"arn:aws:iam::{LOCAL}:role/path/{name}",
        "AssumeRolePolicyDocument": {"Statement": list(statements)},
    }


def _allow(principal, **fields):
    return {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": principal, **fields}


def _entries(*roles, oidc=()):
    return {
        AUTH: _entry(AUTH, {"RoleDetailList": list(roles)}),
        PROVIDERS: _entry(PROVIDERS, {"saml": [], "oidc": list(oidc)}),
    }


def _fact(entries, **kwargs):
    from drystone.facts.iam.external_access import external_access

    return external_access(entries, **kwargs)


def test_excludes_same_account_only_and_non_allow_assume_statements():
    local = _role(
        "Local",
        _allow({"AWS": [LOCAL, f"arn:aws:iam::{LOCAL}:root", f"arn:aws:iam::{LOCAL}:user/local"]}),
        _allow({"AWS": EXTERNAL}, Effect="Deny"),
        _allow({"AWS": EXTERNAL}, Action="sts:TagSession"),
        _allow({"Service": "lambda.amazonaws.com"}),
        _allow(
            {"Federated": f"arn:aws:iam::{LOCAL}:saml-provider/Staff"},
            Action="sts:AssumeRoleWithSAML",
        ),
    )
    fact = _fact(_entries(local))
    assert fact["roles"] == []
    assert fact["evidence_keys"] == [AUTH, PROVIDERS]
    assert set(fact["gaps"]) == {"audit_identity"}


def test_reports_external_accounts_and_external_id_per_statement_not_per_role():
    partner_arn = f"arn:aws:iam::{EXTERNAL}:role/Partner"
    role = _role(
        "PartnerRole",
        _allow(
            {"AWS": [LOCAL, EXTERNAL, partner_arn]},
            Sid="PartnerWithCondition",
            Action=["STS:ASSUMEROLE", "sts:TagSession"],
            Condition={
                "StringEquals": {"STS:externalID": ["synthetic-value-1", "synthetic-value-2"]}
            },
        ),
        _allow(
            {"AWS": partner_arn}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}
        ),
        _allow({"AWS": "*"}, Effect="Deny"),
    )
    fact = _fact(_entries(role))
    (result,) = fact["roles"]
    assert result["role_arn"] == role["Arn"]
    assert result["evidence_key"] == AUTH
    with_id, without_id = result["statements"]
    assert with_id["statement_index"] == 0
    assert with_id["sid"] == "PartnerWithCondition"
    assert with_id["assume_actions"] == ["sts:AssumeRole"]
    assert with_id["principals"] == [
        {"kind": "account", "value": EXTERNAL, "account_id": EXTERNAL},
        {"kind": "account", "value": partner_arn, "account_id": EXTERNAL},
    ]
    assert with_id["external_id"]["status"] == "required"
    assert without_id["statement_index"] == 1
    assert without_id["external_id"]["status"] == "absent"
    assert "synthetic-value" not in json.dumps(fact)
    assert "not proof" in fact["trust_caveat"]


def test_inventories_oidc_and_wildcard_from_url_encoded_trust():
    role = _role(
        "CI",
        _allow({"Federated": OIDC}, Action="sts:AssumeRoleWithWebIdentity"),
        _allow("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}}),
        _allow({"AWS": "*"}),
    )
    role["AssumeRolePolicyDocument"] = quote(json.dumps(role["AssumeRolePolicyDocument"]), safe="")
    fact = _fact(_entries(role, oidc=({"Arn": OIDC, "Url": "ci.example.test"},)))
    oidc, *wildcards = fact["roles"][0]["statements"]
    assert oidc["principals"] == [
        {"kind": "oidc", "value": OIDC, "recorded_in_provider_inventory": True}
    ]
    assert oidc["external_id"]["status"] == "absent"
    assert len(wildcards) == 2
    for wildcard in wildcards:
        assert wildcard["principals"] == [{"kind": "wildcard", "value": "*"}]
        assert wildcard["external_id"]["status"] == "absent"


def test_recognizes_built_in_web_identity_principal_without_local_provider_registration():
    role = _role(
        "Web",
        _allow({"Federated": "accounts.google.com"}, Action="sts:AssumeRoleWithWebIdentity"),
    )
    fact = _fact(_entries(role))
    (statement,) = fact["roles"][0]["statements"]
    assert statement["principals"] == [
        {"kind": "oidc", "value": "accounts.google.com", "recorded_in_provider_inventory": None}
    ]
    assert set(fact["gaps"]) == {"audit_identity"}


def test_only_recognized_account_principal_arn_formats_are_listed():
    session = f"arn:aws:sts::{EXTERNAL}:assumed-role/Partner/session"
    role = _role("Sessions", _allow({"AWS": [session, session.rsplit("/", 1)[0]]}))
    fact = _fact(_entries(role))
    (statement,) = fact["roles"][0]["statements"]
    assert statement["principals"] == [
        {"kind": "account", "value": session, "account_id": EXTERNAL}
    ]
    assert "AWS principal" in fact["gaps"][AUTH][0]


@pytest.mark.parametrize(
    ("condition", "action", "expected"),
    [
        ({"StringLike": {"sts:ExternalId": "client-*"}}, "sts:AssumeRole", "required"),
        ({"StringEqualsIfExists": {"sts:ExternalId": "id"}}, "sts:AssumeRole", "uncertain"),
        ({"StringNotEquals": {"sts:ExternalId": "id"}}, "sts:AssumeRole", "uncertain"),
        ({"Null": {"sts:ExternalId": True}}, "sts:AssumeRole", "uncertain"),
        ({"StringEquals": {"sts:ExternalId": "${aws:username}"}}, "sts:AssumeRole", "uncertain"),
        ({"StringEquals": {"sts:ExternalId": "id"}}, "sts:AssumeRole*", "uncertain"),
        ({"StringEquals": {"sts:ExternalId": "id"}}, "sts:AssumeRoleWithWebIdentity", "uncertain"),
        ({"StringEquals": {"sts:ExternalId": []}}, "sts:AssumeRole", "malformed"),
        ({"StringEquals": {"sts:ExternalId": True}}, "sts:AssumeRole", "malformed"),
        ({"StringEquals": "bad"}, "sts:AssumeRole", "malformed"),
        (None, "sts:AssumeRole", "malformed"),
        ({}, "sts:AssumeRole", "absent"),
    ],
)
def test_external_id_status_does_not_overclaim(condition, action, expected):
    fact = _fact(_entries(_role("Example", _allow("*", Action=action, Condition=condition))))
    (statement,) = fact["roles"][0]["statements"]
    assert statement["external_id"]["status"] == expected
    if expected in {"malformed", "uncertain"}:
        assert any("ExternalId" in gap for gap in fact["gaps"][AUTH])
    else:
        assert AUTH not in fact["gaps"]


def test_unreadable_trust_and_statements_leave_gaps_without_dropping_readable_siblings():
    broken = _role("Unreadable")
    broken["AssumeRolePolicyDocument"] = "not JSON"
    missing = _role("MissingDocument")
    missing.pop("AssumeRolePolicyDocument")
    partial = _role(
        "Partial", None, _allow(None), _allow({"AWS": EXTERNAL}), _allow({"AWS": "AROAUNKNOWN"})
    )
    fact = _fact(_entries(broken, missing, partial, {}))
    (role,) = fact["roles"]
    (statement,) = role["statements"]
    assert statement["statement_index"] == 2
    assert statement["principals"][0]["account_id"] == EXTERNAL
    for label in (
        "Unreadable",
        "MissingDocument",
        "Statement[0]",
        "Statement[1]",
        "Statement[3]",
        "RoleDetailList",
    ):
        assert any(label in gap for gap in fact["gaps"][AUTH])


def test_notprincipal_and_notaction_stay_gaps_not_inferred_principals():
    role = _role(
        "Exceptions",
        {"Effect": "Allow", "Action": "sts:AssumeRole", "NotPrincipal": {"AWS": LOCAL}},
        {"Effect": "Allow", "NotAction": "sts:TagSession", "Principal": "*"},
    )
    fact = _fact(_entries(role))
    assert fact["roles"] == []
    for field in ("NotPrincipal", "NotAction"):
        assert any(field in gap for gap in fact["gaps"][AUTH])


@pytest.mark.parametrize(
    ("mode", "expected"),
    [("missing", None), ("denied", None), ("malformed", None), ("empty", False)],
)
def test_provider_gaps_do_not_erase_oidc_trust(mode, expected):
    entries = _entries(
        _role("CI", _allow({"Federated": OIDC}, Action="sts:AssumeRoleWithWebIdentity"))
    )
    if mode == "missing":
        entries.pop(PROVIDERS)
    elif mode == "denied":
        entries[PROVIDERS] = _entry(PROVIDERS, None, status="access_denied")
    elif mode == "malformed":
        entries[PROVIDERS] = _entry(PROVIDERS, {"oidc": [None]})
    fact = _fact(entries)
    (principal,) = fact["roles"][0]["statements"][0]["principals"]
    assert principal["value"] == OIDC
    assert principal["recorded_in_provider_inventory"] is expected
    assert PROVIDERS in fact["gaps"]
    assert (PROVIDERS in fact["evidence_keys"]) == (mode != "missing")


@pytest.mark.parametrize("entries", [{}, {AUTH: _entry(AUTH, {})}])
def test_missing_or_malformed_authorization_is_a_gap(entries):
    fact = _fact(entries)
    assert fact["roles"] == []
    assert fact["audit_identity"] is None
    assert set(fact["gaps"]) == {AUTH, PROVIDERS, "audit_identity"}
    assert fact["evidence_keys"] == list(entries)


@pytest.mark.parametrize("key", [AUTH, PROVIDERS])
def test_collected_null_payload_is_a_malformed_evidence_gap(key):
    entries = _entries(
        _role("CI", _allow({"Federated": OIDC}, Action="sts:AssumeRoleWithWebIdentity"))
    )
    # Normal validation rejects a collected null; simulate a malformed entry reaching the fact.
    entries[key] = entries[key].model_copy(update={"data": None})

    fact = _fact(entries)

    assert key in fact["evidence_keys"]
    assert key in fact["gaps"]
    assert any("malformed" in gap.lower() and "null" in gap.lower() for gap in fact["gaps"][key])
    if key == AUTH:
        assert fact["roles"] == []
    else:
        (principal,) = fact["roles"][0]["statements"][0]["principals"]
        assert principal["value"] == OIDC
        assert principal["recorded_in_provider_inventory"] is None


def test_uses_resolved_audit_identity_as_read_only_context_even_without_trust_evidence():
    context = MappingProxyType(
        {
            "arn": f"arn:aws:sts::{LOCAL}:assumed-role/Audit/session",
            "source": "point 1.1",
            "citation": "ev:synthetic-snapshot/iam/account_summary/global",
        }
    )
    fact = _fact({}, audit_identity=context)
    assert fact["audit_identity"] == {
        **context,
        "proposed_class": "third party",
        "label": "third party (this audit)",
    }
    assert "audit_identity" not in fact["gaps"]
    assert fact["roles"] == []
    assert "label" not in context
    json.dumps(fact)
