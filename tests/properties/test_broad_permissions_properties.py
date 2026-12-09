import re

from hypothesis import given
from hypothesis import strategies as st

from drystone.facts.iam.broad_permissions import broad_action_decisions

ACCOUNT = "123456789012"
ACTION = "iam:DeactivateMFADevice"
RESOURCE_TYPE = "user"
LITERAL_NAMES = st.text(alphabet=tuple("abc-/[]"), min_size=1, max_size=12).filter(
    lambda name: "//" not in name
)
NAME_PARTS = st.text(alphabet=tuple("abc-/*?[]${}"), min_size=1, max_size=12)


def _document(resource: str, action: str = ACTION) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}],
    }


def _is_broad(resource: str, action: str = ACTION) -> bool:
    allowed, unknowns, _ = broad_action_decisions(
        _document(resource, action), (action,), partition="aws", account_id=ACCOUNT
    )
    assert unknowns == []
    return action in allowed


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
        parts.append(".*" if char == "*" else "." if char == "?" else re.escape(char))
        index += 1
    return re.compile("^" + "".join(parts) + "$")


@given(LITERAL_NAMES)
def test_concrete_resource_without_wildcards_or_variables_is_never_broad(name: str):
    resource = f"arn:aws:iam::{ACCOUNT}:{RESOURCE_TYPE}/{name}"

    assert not _is_broad(resource)


@given(st.sampled_from(("user", "role", "group", "policy", "mfa")))
def test_universal_and_type_wildcard_resources_are_broad(resource_type: str):
    assert _is_broad("*")
    assert _is_broad(f"arn:aws:iam::{ACCOUNT}:{resource_type}/*")


@given(NAME_PARTS)
def test_replacing_name_literal_with_star_never_turns_broad_resource_narrow(name: str):
    resource = f"arn:aws:iam::{ACCOUNT}:{RESOURCE_TYPE}/{name}"
    broad_before = _is_broad(resource)
    literal_offsets = [index for index, char in enumerate(name) if char not in "*?${}"]
    if not broad_before or not literal_offsets:
        return

    offset = literal_offsets[0]
    mutated = name[:offset] + "*" + name[offset + 1 :]

    assert _is_broad(f"arn:aws:iam::{ACCOUNT}:{RESOURCE_TYPE}/{mutated}")


@given(st.sampled_from(("*", f"arn:aws:iam::{ACCOUNT}:user/*")))
def test_broad_resource_matches_at_least_one_generated_name(resource: str):
    assert _is_broad(resource)
    regex = _reference_regex(resource)
    candidates = [
        f"arn:aws:iam::{ACCOUNT}:user/{name}" for name in ("a", "ab", "alice", "team/a", "b", "a-b")
    ]

    assert any(regex.fullmatch(candidate) for candidate in candidates)
