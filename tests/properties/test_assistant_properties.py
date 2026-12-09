"""Property tests for assistant privacy redaction."""

from __future__ import annotations

import string

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from drystone.privacy import Redactor

NAME_ALPHABET = string.ascii_letters + string.digits + "-_.:/@éñøЖ中"
NAME_CHARS = st.text(alphabet=NAME_ALPHABET, min_size=3, max_size=40).filter(
    lambda value: any(ch.isalnum() for ch in value)
)
# Round trips need canonical casing and must avoid unrelated account/IP/host/path/secret scrubbers.
ROUND_TRIP_NAMES = st.text(alphabet=string.ascii_lowercase, min_size=4, max_size=10)
FILLER = st.text(alphabet=string.ascii_letters + string.digits + " -_:/@", min_size=0, max_size=20)
ROUND_TRIP_FILLER = st.text(alphabet=string.ascii_letters, min_size=0, max_size=20)

PROP_SETTINGS = settings(
    max_examples=200,
    deadline=None,
    suppress_health_check=(HealthCheck.filter_too_much, HealthCheck.too_slow),
)


@PROP_SETTINGS
@given(
    names=st.lists(ROUND_TRIP_NAMES, min_size=1, max_size=5, unique=True),
    filler=ROUND_TRIP_FILLER,
)
def test_restore_redact_round_trip_for_registered_names(names: list[str], filler: str) -> None:
    redactor = Redactor()
    for name in names:
        redactor.register("RESOURCE", name)
    # Canonical lowercase letters and letter-only separators cannot form an unrelated
    # account, IP, host, path, or secret that a different scrubber cannot restore.
    text = (f" |{filler}| ").join(names)

    assert redactor.restore(redactor.redact(text)) == text


@PROP_SETTINGS
@given(names=st.lists(ROUND_TRIP_NAMES, min_size=2, max_size=4, unique=True))
def test_adjacent_registered_names_round_trip(names: list[str]) -> None:
    redactor = Redactor()
    for name in names:
        redactor.register("RESOURCE", name)
    # No literal issued placeholders in input: restore cannot infer their provenance.
    text = "".join(names)
    output = redactor.redact(text)

    assert redactor.restore(output) == text


def test_registered_numeric_names_round_trip_when_separated() -> None:
    names = ["000", "0000", "00000000000", "000000000000", "00000000000000"]
    redactor = Redactor()
    for name in names:
        redactor.register("RESOURCE", name)
    text = " |safe| ".join(names)

    assert redactor.restore(redactor.redact(text)) == text
    assert redactor.redact("0" * 100) == "[REDACTED]"


@PROP_SETTINGS
@given(names=st.lists(NAME_CHARS, min_size=1, max_size=5, unique=True), filler=FILLER)
def test_redacted_prompt_is_idempotent_under_second_redaction(
    names: list[str], filler: str
) -> None:
    redactor = Redactor()
    for name in names:
        redactor.register("RESOURCE", name)
    text = (filler + " ").join(names)
    once = redactor.redact(text)

    assert redactor.redact(once) == once


@PROP_SETTINGS
@given(names=st.lists(NAME_CHARS, min_size=1, max_size=5, unique=True))
def test_placeholder_numbering_is_stable_for_same_input_order(names: list[str]) -> None:
    first = Redactor()
    second = Redactor()
    for name in names:
        first.register("RESOURCE", name)
        second.register("RESOURCE", name)
    text = " ".join(names)

    assert first.redact(text) == second.redact(text)
