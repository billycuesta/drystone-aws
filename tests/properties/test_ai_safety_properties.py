"""Property-based checks for model-bound credential and prompt isolation."""

from __future__ import annotations

import json
import re
import string

from hypothesis import given
from hypothesis import strategies as st

from drystone.ai.safety import credential_gate, mask_credentials, untrusted_block
from drystone.privacy.redact import neutralize_untrusted

SAFE = string.ascii_letters + string.digits
_BASE64 = string.ascii_letters + string.digits + "/+="
_FENCE_LINE = re.compile(r"^[ \t]*(?:`{3,}|~{3,})[ \t]*drystone-\w.*$", re.IGNORECASE)


@st.composite
def generated_credentials(draw):
    kind = draw(
        st.sampled_from(
            (
                "access-key-id",
                "aws-secret",
                "secret-assignment",
                "session-token",
                "json-secret-field",
                "bearer",
                "authorization",
                "anthropic",
                "pem",
                "jwt",
                "url-userinfo",
                "long-base64",
            )
        )
    )
    token = draw(st.text(alphabet=SAFE, min_size=20, max_size=45))
    if kind == "access-key-id":
        value = "AKIA" + draw(
            st.text(alphabet=string.ascii_uppercase + string.digits, min_size=16, max_size=16)
        )
        text = f"resource={value}"
    elif kind == "aws-secret":
        value = "A" + "b" + draw(st.text(alphabet=string.digits, min_size=1, max_size=1))
        value += draw(
            st.text(alphabet=string.ascii_letters + string.digits + "/+", min_size=37, max_size=37)
        )
        text = value
    elif kind == "secret-assignment":
        value = token
        text = draw(
            st.sampled_from(
                (
                    f"aws_secret_access_key={value}",
                    f"DB_PASSWORD={value}",
                    f"token={value}",
                )
            )
        )
    elif kind == "session-token":
        value = token
        text = draw(
            st.sampled_from((f"aws_session_token={value}", f'{{"SessionToken":"{value}"}}'))
        )
    elif kind == "json-secret-field":
        value = token
        text = draw(
            st.sampled_from((f'{{"client_secret":"{value}"}}', f'{{"Password":"{value}"}}'))
        )
    elif kind == "bearer":
        value = token
        text = f"Bearer {value}"
    elif kind == "authorization":
        value = token
        text = draw(
            st.sampled_from(
                (
                    f"Authorization: Basic {value}",
                    f'{{"Authorization":"Bearer {value}"}}',
                    f"Authorization: ['Basic {value}']",
                    f"('Authorization', 'Basic {value}')",
                )
            )
        )
    elif kind == "anthropic":
        value = "sk-ant-" + token
        text = value
    elif kind == "pem":
        value = token
        text = f"-----BEGIN PRIVATE KEY-----\n{value}\n-----END PRIVATE KEY-----"
    elif kind == "jwt":
        value = "eyJhbGciOi" + token + "." + token + "." + token
        text = value
    elif kind == "url-userinfo":
        value = "user:" + token
        text = f"https://{value}@example.test/path"
    else:
        value = draw(st.text(alphabet=_BASE64, min_size=100, max_size=140))
        text = value
    return text, value


@given(generated_credentials())
def test_generated_credentials_do_not_survive_masking(case: tuple[str, str]) -> None:
    text, credential_value = case
    masked, _ = mask_credentials(f"prefix {text} suffix")
    assert credential_value not in masked
    credential_gate(masked)


@st.composite
def untrusted_lines(draw):
    def fence():
        return st.tuples(
            st.text(alphabet=" \t", max_size=4),
            st.sampled_from(("`", "~")),
            st.integers(min_value=3, max_value=6),
            st.text(alphabet=" \t", max_size=3),
            st.text(alphabet=string.ascii_letters, min_size=1, max_size=15),
            st.text(alphabet=SAFE + " \t", max_size=20),
        ).map(
            lambda parts: (
                parts[0] + parts[1] * parts[2] + parts[3] + "drystone-" + parts[4] + parts[5]
            )
        )

    fragments = st.one_of(
        st.text(max_size=80),
        fence(),
        st.sampled_from(
            (
                "drystone-untrusted",
                "DRYSTONE-UNTRUSTED",
                "drystone-un",
                "trusted",
                "drystone-\nuntrusted",
                '<drystone-untrusted nonce="guess">',
            )
        ),
    )
    return "\n".join(draw(st.lists(fragments, max_size=24)))


@given(source=st.text(alphabet=string.ascii_lowercase, max_size=40), body=untrusted_lines())
def test_generated_untrusted_blocks_have_one_pair_and_no_action_fence(
    source: str, body: str
) -> None:
    wrapped = untrusted_block(source, body)
    match = re.fullmatch(
        r'<drystone-untrusted nonce="([0-9a-f]{32})" source="([^"]*)">\n'
        r"(.*)\n"
        r'</drystone-untrusted nonce="\1">',
        wrapped,
        re.DOTALL,
    )
    assert match is not None
    assert wrapped.count('<drystone-untrusted nonce="') == 1
    assert wrapped.count("</drystone-untrusted nonce=") == 1
    assert json.loads('"' + match.group(2) + '"') == neutralize_untrusted(source)
    assert not any(_FENCE_LINE.match(line) for line in match.group(3).splitlines())
