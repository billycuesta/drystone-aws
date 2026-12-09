import re

from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.iam_glob import iam_glob_match

ALPHABET = tuple("ab/:*?,-[]${}")
TOKENS = st.sampled_from(ALPHABET + ("${aws:username}", "${aws:userid}", "${*}", "${?}", "${$}"))
PATTERNS = st.lists(TOKENS, min_size=0, max_size=8).map("".join)
TEXTS = st.text(
    alphabet=ALPHABET + ("u", "s", "e", "r", "n", "m", "i", "d", "w"), min_size=0, max_size=16
)


def _reference_regex(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    index = 0
    while index < len(pattern):
        if pattern.startswith("${", index):
            end = pattern.find("}", index + 2)
            if end != -1:
                body = pattern[index + 2 : end]
                raw = pattern[index : end + 1]
                parts.append(re.escape(body if body in {"*", "?", "$"} else raw))
                index = end + 1
                continue
        char = pattern[index]
        if char == "*":
            parts.append(".*")
        elif char == "?":
            parts.append(".")
        else:
            parts.append(re.escape(char))
        index += 1
    return re.compile("^" + "".join(parts) + "$", re.DOTALL)


@given(PATTERNS, TEXTS)
def test_iam_glob_matches_independent_regex_reference(pattern: str, text: str):
    assert iam_glob_match(pattern, text) == bool(_reference_regex(pattern).fullmatch(text))
