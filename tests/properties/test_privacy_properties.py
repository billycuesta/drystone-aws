"""Hypothesis privacy properties for Phase P crash/report redaction."""

from __future__ import annotations

import re

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from drystone.core.runlog import redact_secrets
from drystone.crash.gate import PrivacyLeakError, privacy_gate
from drystone.crash.redact import Redactor

AWS_KEY_PREFIXES = st.sampled_from(("AKIA", "ASIA"))
AWS_KEY_BODY = st.text(
    alphabet=tuple("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), min_size=16, max_size=16
)
ACCOUNT_IDS = st.from_regex(r"[1-9][0-9]{11}", fullmatch=True)
EMAILS = st.builds(
    lambda user, host, tld: f"{user}@{host}.{tld}",
    st.text(
        alphabet=tuple("abcdefghijklmnopqrstuvwxyz0123456789._"), min_size=1, max_size=12
    ).filter(lambda value: not value.startswith(".") and not value.endswith(".")),
    st.text(alphabet=tuple("abcdefghijklmnopqrstuvwxyz0123456789-"), min_size=2, max_size=12),
    st.sampled_from(("com", "net", "io")),
)
IPV4S = st.builds(
    lambda a, b, c, d: f"{a}.{b}.{c}.{d}",
    st.integers(min_value=1, max_value=223),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=0, max_value=255),
    st.integers(min_value=1, max_value=254),
)
SECRET_SUBSTRINGS = st.one_of(
    st.builds(lambda prefix, body: prefix + body, AWS_KEY_PREFIXES, AWS_KEY_BODY),
    ACCOUNT_IDS,
    EMAILS,
    IPV4S,
)
CONTEXT = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ _=-.,[]{}()\n"),
    min_size=0,
    max_size=30,
)
BENIGN = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ _-"), max_size=200
).filter(lambda value: not re.search(r"\bbearer\s", value, re.IGNORECASE))
GENERAL = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _=:/.-@\n"),
    max_size=200,
)


def _redactor_output(text: str) -> str:
    return Redactor().redact(text)


# P1. Idempotence


@given(GENERAL)
def test_p1_redact_secrets_is_idempotent(text: str) -> None:
    assert redact_secrets(redact_secrets(text)) == redact_secrets(text)


@given(GENERAL)
def test_p1_redactor_is_idempotent(text: str) -> None:
    redactor = Redactor()
    once = redactor.redact(text)
    assert redactor.redact(once) == once


# P2. No leak


HOST_LABEL = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyz0123456789-"), min_size=1, max_size=12
).filter(lambda value: value[0].isalpha() and value[-1].isalnum())
# Use host-like endings, not file suffixes the redactor intentionally preserves (e.g. .log).
HOST_TLD = st.sampled_from(("corp", "local", "internal"))
HOSTNAMES = st.builds(
    lambda labels, tld: ".".join([*labels, tld]),
    st.lists(HOST_LABEL, min_size=1, max_size=3),
    HOST_TLD,
)


# Public package/module prefixes are intentionally retained as dotted names.
SAFE_DOTTED_PREFIXES = ("drystone.", "botocore.", "boto3.", "pydantic.")


@given(HOSTNAMES.filter(lambda host: not host.startswith(SAFE_DOTTED_PREFIXES)))
def test_generated_hosts_are_redacted_and_redacted_output_passes_gate(host: str) -> None:
    output = Redactor().redact(host)
    assert host not in output
    privacy_gate(output)


def test_drystone_dotted_name_is_preserved_and_passes_gate() -> None:
    host = "drystone.aa"
    assert Redactor().redact(host) == host
    privacy_gate(host)


@given(CONTEXT, SECRET_SUBSTRINGS, CONTEXT)
def test_p2_generated_sensitive_substrings_do_not_survive_redactor(
    prefix: str, secret: str, suffix: str
) -> None:
    output = Redactor().redact(prefix + " " + secret + " " + suffix)
    assert secret not in output
    privacy_gate(output)


# P3. Consistency


@given(ACCOUNT_IDS, ACCOUNT_IDS.filter(lambda value: value != "123456789012"))
def test_p3_account_placeholders_are_consistent_and_distinct(first: str, second: str) -> None:
    assume(first != second)
    redactor = Redactor()
    output = redactor.redact(f"{first} arn:aws:iam::{first}:role/Admin {second}")
    first_tokens = re.findall(r"<ACCOUNT_\d+>", output)
    assert len(set(first_tokens[:2])) == 1
    assert len(set(first_tokens)) == 2


# P4. Benign text is preserved


@given(BENIGN)
def test_p4_benign_text_without_sensitive_delimiters_is_preserved(text: str) -> None:
    assert redact_secrets(text) == text
    assert Redactor().redact(text) == text


def test_redact_secrets_redacts_bearer_tokens_regardless_of_case() -> None:
    assert redact_secrets("Bearer abc") == "Bearer [REDACTED]"
    assert redact_secrets("BEARER A") == "Bearer [REDACTED]"


# P5. Gate rejects raw high-risk tokens


@given(ACCOUNT_IDS)
def test_p5_gate_never_passes_raw_account_ids(account_id: str) -> None:
    with pytest.raises(PrivacyLeakError):
        privacy_gate(account_id)


@given(AWS_KEY_BODY)
def test_p5_gate_never_passes_raw_akia_keys(body: str) -> None:
    with pytest.raises(PrivacyLeakError):
        privacy_gate("AKIA" + body)


# P6. UUIDs are not account ids


@given(st.uuids())
def test_p6_gate_allows_canonical_uuid_values(uuid: object) -> None:
    privacy_gate(str(uuid))


def test_p6_gate_allows_uuid_regression_and_surrounding_text() -> None:
    privacy_gate("RequestId 123e4567-e89b-12d3-a456-426614174000")
    privacy_gate("before 123e4567-e89b-12d3-a456-426614174000 after")


# P7. IPv6 literals are redacted and gated
# R2-B3 excludes the all-zeros address "::": it has no hex digit, so reading it as an
# address destroyed "arn:aws:s3:::..." empty fields and Python slices, and it carries no
# identifying information (it is the IPv6 equivalent of 0.0.0.0).
IPV6_WITH_IDENTITY = st.ip_addresses(v=6).filter(lambda ip: str(ip) != "::")


@given(IPV6_WITH_IDENTITY)
def test_p7_ipv6_literals_do_not_survive_redactor(ip: object) -> None:
    text = f"prefix {ip} suffix"
    output = Redactor().redact(text)
    assert str(ip) not in output
    privacy_gate(output)


@given(IPV6_WITH_IDENTITY)
def test_p7_gate_never_passes_raw_ipv6_literals(ip: object) -> None:
    with pytest.raises(PrivacyLeakError):
        privacy_gate(f"prefix {ip} suffix")


# P8. Absolute path privacy

PATH_SEGMENTS = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyz"),
    min_size=2,
    max_size=12,
).filter(lambda value: not value.lower().startswith(("drystone", "site-packages", "path")))


@given(st.lists(PATH_SEGMENTS, min_size=2, max_size=6))
def test_p8_generated_external_absolute_path_segments_do_not_survive_redactor(
    segments: list[str],
) -> None:
    path = "/" + "/".join(segments)
    output = Redactor().redact(path)
    for segment in segments:
        assert segment not in output
    privacy_gate(output)


# P9. S3 ARNs with empty region/account fields keep their shape

S3_BUCKET_PARTS = st.from_regex(r"[a-z0-9-]{3,20}", fullmatch=True).filter(
    lambda value: not value.startswith("-") and not value.endswith("-")
)
S3_KEYS = st.from_regex(r"[a-z0-9-]{1,20}", fullmatch=True)


@given(S3_BUCKET_PARTS, S3_KEYS)
def test_p9_generated_s3_arns_keep_empty_fields_and_pass_gate(bucket: str, key: str) -> None:
    text = f"arn:aws:s3:::{bucket}/{key}"
    output = Redactor().redact(text)

    assert output.startswith("arn:aws:s3:::")
    privacy_gate(output)


# P10. Absolute path scanner variants never leak sentinel segments

PATH_WORDS = st.text(
    alphabet=tuple("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"),
    min_size=2,
    max_size=10,
).filter(lambda value: value not in {"site-packages", "dist-packages", "drystone"})
SENTINELS = st.sampled_from(("SentinelAcme", "ClientBob", "AuditCorp"))


def _pathred_variants(segments: list[str]) -> st.SearchStrategy[str]:
    posix = "/" + "/".join(segments)
    win_single = "D:\\" + "\\".join(segments)
    win_doubled = "D:\\\\" + "\\\\".join(segments)
    unc_single = "\\\\server\\share\\" + "\\".join(segments)
    unc_doubled = "\\\\\\\\server\\\\share\\\\" + "\\\\".join(segments)
    file_url = "file:///" + "/".join(segments)
    quoted_spaces = "'" + "/Volumes/" + " ".join(segments) + "/x.json'"
    return st.sampled_from(
        (posix, win_single, win_doubled, unc_single, unc_doubled, file_url, quoted_spaces)
    )


@given(st.lists(PATH_WORDS, min_size=2, max_size=5), SENTINELS, st.data())
def test_p10_path_candidates_never_preserve_sentinel_segments(
    segments: list[str], sentinel: str, data: st.DataObject
) -> None:
    insert_at = data.draw(st.integers(min_value=0, max_value=len(segments)))
    path_segments = [*segments]
    path_segments.insert(insert_at, sentinel)
    candidate = data.draw(_pathred_variants(path_segments))
    text = f"prefix {candidate} suffix"
    output = Redactor().redact(text)
    assert sentinel not in output
    privacy_gate(output)
