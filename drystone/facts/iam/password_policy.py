"""Pure evaluation of IAM account password policy evidence."""

from collections.abc import Mapping

PASSWORD_POLICY_KEY = "iam/password_policy"
_BOOLEAN_FIELDS = frozenset(
    {
        "RequireSymbols",
        "RequireUppercaseCharacters",
        "RequireLowercaseCharacters",
        "RequireNumbers",
    }
)


def evaluate_password_policy(data: object, *, field: str, threshold: int) -> tuple[bool, str]:
    """Evaluate account policy values, including IAM defaults when none is set.

    AWS documents that without a custom policy IAM applies its default password
    policy (minimum length 8, no complexity requirements, no expiration, and no
    reuse prevention): https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_passwords_account-policy.html
    The collector represents that state as ``{"configured": false}``; it is a
    real policy failure, distinct from unavailable evidence.
    """
    if not isinstance(data, Mapping) or not isinstance(data.get("configured"), bool):
        raise TypeError("iam/password_policy must contain a boolean configured field")
    if data["configured"] is False:
        return False, "no password policy configured (IAM defaults apply)"

    policy = data.get("policy")
    if not isinstance(policy, Mapping):
        raise TypeError("configured password policy evidence must include a policy object")
    raw = policy.get(field)
    if field in _BOOLEAN_FIELDS:
        passed = raw is True
        expected = "true"
    elif field == "MaxPasswordAge":
        passed = isinstance(raw, int) and not isinstance(raw, bool) and 0 < raw <= threshold
        expected = f"1-{threshold} days"
    else:
        passed = isinstance(raw, int) and not isinstance(raw, bool) and raw >= threshold
        expected = (
            f"at least {threshold} previous passwords"
            if field == "PasswordReusePrevention"
            else f"at least {threshold}"
        )
    summary = (
        f"Password policy {field} is {raw!r}; expected {expected}."
        if not passed
        else f"Password policy {field} is {raw}; requirement is {expected}."
    )
    return passed, summary
