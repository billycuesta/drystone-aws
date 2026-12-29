"""Formatting between paths cannot hide a private path from either scanner user."""

import string

import pytest
from hypothesis import example, given, settings
from hypothesis import strategies as st

from drystone.privacy import privacy_gate, redact_for_sharing
from drystone.privacy.gate import PrivacyLeakError

_MASKED_PREFIXES = (
    "<PATH>",
    "<PATH>/x",
    "<PATH>/drystone/projects/<PROJECT_1>/project.json",
    "<stdlib>/json/decoder.py",
    "/evidence/<ROLE_1>/result.json",
    "/Users/<USER_1>",
    "~/snaps/<SNAPSHOT_1>/evidence/x.json",
)
_PRIVATE_PATHS = (
    ("/srv/clientx/a", "clientx"),
    ("/Volumes/C/a", "Volumes"),
    (r"D:\Clients\Acme\a", "Acme"),
    (r"\\server\share\a", "share"),
    ("//server/share/a", "share"),
    (r"\Clients\Acme\a", "Acme"),
)
_DELIMITER = st.text(
    alphabet=st.one_of(
        st.sampled_from(string.punctuation + string.whitespace),
        st.characters(categories=("P", "Z", "Sm", "Sk")),
    ),
    min_size=1,
    max_size=8,
)
_QUOTES = st.sampled_from([('"', '"'), ("'", "'"), ("`", "`"), ("“", "”"), ("[", "]")])


@st.composite
def formatting(draw):
    """Wrap the whole expression and its right operand independently."""
    delimiter = draw(_DELIMITER)
    outer = draw(st.lists(_QUOTES, max_size=3))
    inner = draw(st.lists(_QUOTES, max_size=3))
    return (
        "".join(left for left, _ in outer),
        delimiter + "".join(left for left, _ in inner),
        "".join(right for _, right in reversed(outer + inner)),
    )


@settings(max_examples=300)
@given(prefix=st.sampled_from(_MASKED_PREFIXES), wrappers=formatting())
@example(prefix="<PATH>/x", wrappers=('"', "|[('`", "`')]\""))
@example(prefix="<PATH>/x", wrappers=("", "&{", "}"))
@example(prefix="<PATH>", wrappers=("", "_", ""))
def test_every_private_path_start_is_checked(prefix, wrappers) -> None:
    before, between, after = wrappers
    for private, sensitive_segment in _PRIVATE_PATHS:
        text = f"{before}{prefix}{between}{private}{after}"
        with pytest.raises(PrivacyLeakError, match="absolute-path"):
            privacy_gate(text)

        masked = redact_for_sharing(text)
        assert sensitive_segment not in masked
        privacy_gate(masked)
        assert redact_for_sharing(masked) == masked
