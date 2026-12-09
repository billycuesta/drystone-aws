"""Model-bound credential and untrusted-content safety contracts."""

import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from drystone.ai.safety import (
    CredentialLeakError,
    credential_gate,
    mask_credentials,
    untrusted_block,
)


@pytest.mark.parametrize(
    ("value", "kind"),
    [
        ("AKIA" + "A" * 16, "AWS access key ID"),
        ("Ab1/" * 10, "AWS secret access key"),
        ("aws_secret_access_key = topSecret", "AWS secret access key"),
        ("aws_session_token=temporarySecret", "AWS session token"),
        ('{"SessionToken":"sessionValue"}', "session token"),
        ("Bearer opaqueValue", "bearer token"),
        ("Authorization: Basic abc123", "authorization value"),
        ('{"Authorization":"Basic abc123"}', "authorization value"),
        ("Authorization: ['Basic abc123']", "authorization value"),
        ("('Authorization', 'Basic abc123')", "authorization value"),
        ("token=opaqueValue", "secret field"),
        ("Proxy-Authorization: Digest abc123", "authorization value"),
        ("sk-ant-opaqueValue", "Anthropic API key"),
        ("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----", "PEM private key"),
        ("eyJhbGciOiJIUzI1NiJ9.abcdefgh.abcdefgh", "JWT"),
        ("https://user:password@example.com/path", "URL userinfo"),
        ("aB1/" * 26, "long base64 token"),
        ('{"client_secret":"my-secret"}', "secret field"),
        ("DB_PASSWORD=quotedSecret", "secret field"),
    ],
)
def test_masks_each_credential_kind(value: str, kind: str) -> None:
    masked, matches = mask_credentials(value)
    assert len(matches) == 1
    match = matches[0]
    assert match.kind == kind
    assert match.length > 0
    assert match.position >= 0
    assert f"<secret: {match.length} chars, looks like an {kind}>" in masked or (
        f"<secret: {match.length} chars, looks like a {kind}>" in masked
    )
    assert value[match.position : match.position + match.length] not in masked
    credential_gate(masked)


def test_preserves_real_client_identifiers() -> None:
    text = "123456789012 arn:aws:iam::123456789012:role/Audit 192.0.2.1 Alice"
    assert mask_credentials(text) == (text, [])
    credential_gate(text)


def test_gate_blocks_leftover_credential_without_echoing_it() -> None:
    value = "sk-ant-pleaseNeverEchoMe"
    with pytest.raises(CredentialLeakError) as error:
        credential_gate(value)
    assert value not in str(error.value)


def test_fake_typed_placeholder_cannot_hide_an_aws_key() -> None:
    value = "AKIA" + "A" * 16
    forged = f"<secret: 20 chars, looks like {value}>"
    masked, matches = mask_credentials(forged)
    assert value not in masked
    assert matches
    with pytest.raises(CredentialLeakError):
        credential_gate(forged)


def test_multiple_credentials_keep_original_positions() -> None:
    text = "AKIA" + "A" * 16 + " and sk-ant-exampleValue"
    masked, matches = mask_credentials(text)
    assert [text[item.position : item.position + item.length] for item in matches] == [
        "AKIA" + "A" * 16,
        "sk-ant-exampleValue",
    ]
    assert " and " in masked


def test_untrusted_block_has_fresh_nonce_and_cannot_be_closed_by_previous_marker() -> None:
    first = untrusted_block("project form", "hello")
    second = untrusted_block("project form", first + "\nend")
    first_nonce = re.search(r'nonce="([0-9a-f]+)"', first)
    second_nonce = re.search(r'nonce="([0-9a-f]+)"', second)
    assert first_nonce and second_nonce and first_nonce.group(1) != second_nonce.group(1)
    assert second.count("<drystone-untrusted nonce=") == 1
    assert second.count("</drystone-untrusted nonce=") == 1
    assert f'</drystone-untrusted nonce="{first_nonce.group(1)}">' not in second


@pytest.mark.parametrize(
    "fence",
    [
        "```drystone-log json",
        "~~~drystone-log",
        "````drystone-log",
        "``` drystone-log",
    ],
)
def test_untrusted_block_defuses_common_action_fence_variants(fence: str) -> None:
    wrapped = untrusted_block("evidence ec2/vpcs eu-central-1", fence + "\n{}\n```")
    assert "[defused action fence]" in wrapped
    body = wrapped.splitlines()[1:-1]
    assert not any(_ACTION_FENCE_LINE.match(line) for line in body)


_ACTION_FENCE_LINE = re.compile(r"^[ \t]*(?:`{3,}|~{3,})[ \t]*drystone-\w.*$", re.IGNORECASE)


@pytest.mark.parametrize(
    "fence", ["```drystone-log", "  ```DRYSTONE-LOG ", "\t```drystone-evidence"]
)
def test_untrusted_block_defuses_original_action_fence_forms(fence: str) -> None:
    wrapped = untrusted_block("evidence ec2/vpcs eu-central-1", fence + "\n{}\n```")
    assert "[defused action fence]" in wrapped
    assert not any(_ACTION_FENCE_LINE.match(line) for line in wrapped.splitlines()[1:-1])


def test_untrusted_block_neutralizes_controls_and_masks_secrets() -> None:
    wrapped = untrusted_block("project form", "hello\x1b\u202e\u200b sk-ant-hiddenValue")
    assert not any(char in wrapped for char in ("\x1b", "\u202e", "\u200b"))
    assert "sk-ant-hiddenValue" not in wrapped
    credential_gate(wrapped)


@given(
    st.text(alphabet=st.characters(min_codepoint=65, max_codepoint=90), min_size=16, max_size=16)
)
def test_generated_access_keys_never_survive(prefix: str) -> None:
    value = "AKIA" + prefix
    masked, _ = mask_credentials("before " + value + " after")
    assert value not in masked
    credential_gate(masked)


@given(st.text(max_size=300))
def test_random_untrusted_text_cannot_add_a_delimiter_or_action(text: str) -> None:
    wrapped = untrusted_block("project form", text)
    parsed = re.fullmatch(
        r'<drystone-untrusted nonce="([0-9a-f]{32})" source="project form">\n'
        r'(.*)\n</drystone-untrusted nonce="\1">',
        wrapped,
        re.DOTALL,
    )
    assert parsed is not None
    assert wrapped.count("<drystone-untrusted nonce=") == 1
    assert wrapped.count("</drystone-untrusted nonce=") == 1
    assert not re.search(r"(?im)^[ \t]*```drystone-(?:log|evidence)[ \t]*$", wrapped)
    credential_gate(wrapped)
