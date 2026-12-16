"""Synthetic adversarial examples at the configuration detector boundary."""

import json

import pytest

from drystone.ai.safety import configuration_credentials

RANDOM = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"
TAIL = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1BbZ3aF9dK2"


@pytest.mark.parametrize(
    "key,value",
    [
        ("DB_PASSWORD", "$(echo Sup3rS3cret)"),
        ("DB_PASSWORD", '$(echo -n "Sup3rS3cret!" | base64 -d)'),
        ("API_KEY", '"$(printf %s abcDEF123ghiJKL)"'),
        ("PGPASSWORD", "$(echo s3cretValue)"),
        ("TOKEN", "$(cat /etc/sample; echo syntheticPass)"),
        ("TOKEN", "$(cat /etc/sample | openssl base64 -d)"),
        ("TOKEN", "$(curl --data syntheticPass https://example.invalid)"),  # gitleaks:allow
        ("TOKEN", "$(curl -H 'Authorization: syntheticPass' https://example.invalid)"),
        ("TOKEN", "$(curl -H 'X-aws-ec2-metadata-token: $TOKEN' https://example.invalid)"),
        ("TOKEN", "$(wget -qO- https://example.invalid syntheticPass)"),
        ("TOKEN", "$(wget -O /tmp/sample https://example.invalid)"),
        ("TOKEN", f"$(cat /etc/{RANDOM})"),
        ("TOKEN", "$(aws ssm get-parameter --name /demo/ref --query 'syntheticPass')"),
        ("TOKEN", "$(cat syntheticPass)"),
        ("TOKEN", "$(curl https://example.invalid && cat /etc/sample)"),
        ("TOKEN", "$(curl https://example.invalid/$(echo syntheticPass))"),
    ],
)
def test_unsafe_substitution_is_not_exempt_in_shell_env_or_json(key, value):
    assert configuration_credentials(value, key)
    assert configuration_credentials(f"export {key}={value}\n", script=True)
    assert configuration_credentials(json.dumps({key: value.strip('"')}))


@pytest.mark.parametrize(
    "value",
    [
        "$(cat /run/secrets/service)",
        "$(curl -fsSL https://example.invalid/credentials)",
        "$(wget -qO- https://example.invalid/credentials)",
        "$(aws secretsmanager get-secret-value --secret-id /demo/ref "
        "--query SecretString --output text)",
        "$(aws ssm get-parameter --name /demo/ref --with-decryption --query Parameter.Value)",
        "$(aws secretsmanager get-secret-value --secret-id service/db --query SecretString)",
        "$(curl --max-time 1.5 --url ${ENDPOINT})",
    ],
)
def test_read_only_fetch_reference_has_no_marker(value):
    assert not configuration_credentials(value, "TOKEN")
    assert not configuration_credentials(f'export TOKEN="{value}"', script=True)


@pytest.mark.parametrize("value", ["$uperS3cretPw", "${uperS3cretPw}", "$XGvOoNZYW2mZp0"])
def test_mixed_case_variable_reference_requires_script_context(value):
    assert configuration_credentials(value, "PASSWORD")
    assert configuration_credentials(f"password={value}")
    assert not configuration_credentials(f"password={value}", script=True)


@pytest.mark.parametrize(
    "url",
    [
        f"https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/{RANDOM[:24]}",
        "https://discord.com/api/webhooks/100000000000000000/" + RANDOM * 2 + "Abcd",
        f"https://api.telegram.org/bot123456789:{RANDOM}abc/sendMessage",
        "https://hooks.slack.com/services/T00000000/B00000000/" + "Z" * 24,
        f"https://example.invalid/bot/{RANDOM}",
        f"https://example.invalid/{RANDOM[:13]}.{RANDOM[13:]}",
        f"https://example.invalid/{RANDOM}/next?mode=demo",
        f"https://sqs.us-east-1.amazonaws.com/867530912345/{RANDOM}-867530912345-us-east-1",
        "https://example.invalid/" + "".join(f"%{ord(char):02x}" for char in RANDOM),
    ],
)
def test_tokenized_urls_are_detected_without_a_field_hint(url):
    assert configuration_credentials(url, "ENDPOINT")
    assert configuration_credentials(f"curl '{url}'", script=True)


@pytest.mark.parametrize("key", ["TOKEN", "PASSWORD_URL", "API_TOKEN_ID", "SECRET_BUCKET"])
def test_identifier_suffix_does_not_override_secret_hint(key):
    assert configuration_credentials("https://example.invalid/plain", key)
    assert configuration_credentials("fake-example-value", key)
    assert configuration_credentials(f'{key}: "https://example.invalid/plain"')


def test_unknown_scheme_and_secret_assignment_are_not_references():
    assert configuration_credentials("pw://Sup3rS3cr3t", "PASSWORD")
    assert configuration_credentials(f"curl custom://example.invalid/{RANDOM}", script=True)
    assert configuration_credentials(f"secret=https://example.invalid/{RANDOM}")
    assert configuration_credentials(f"token: https://example.invalid/{RANDOM}")
    assert configuration_credentials("password=arn:aws:s3:::example-bucket")
    assert configuration_credentials("password=arn:aws:x:::fake-example-value")


@pytest.mark.parametrize(
    "arn",
    [
        f"arn:aws:x:::{TAIL}",
        f"arn:aws:s3:::example-bucket/{TAIL}",
        f"arn:aws:s3:::example-bucket/{TAIL[:-2]}+/",
        f"arn:aws:iam::867530912345:role/{TAIL}",
    ],
)
def test_arn_does_not_hide_base64_shaped_resource_tail(arn):
    assert configuration_credentials(arn, "APP_ARN")


@pytest.mark.parametrize(
    "field,value",
    [
        (
            "APP_QUEUE",
            "https://sqs.us-east-1.amazonaws.com/867530912345/synthetic-queue-name-matches-2026",
        ),
        ("APP_ENDPOINT", "https://sample-service-preview.us-east-1.example.invalid/status"),
        ("APP_ARN", "arn:aws:iam::867530912345:role/SyntheticAppA9B8C7D6E5F4-2026"),
        ("APP_ID", "i-0123456789abcdef0"),
        ("APP_REGION", "eu-west-2"),
        ("APP_BUCKET", "prjxyz-blkfm-867530912345-eu-west-2"),
        ("APP_URI", "s3://prjxyz-blkfm-867530912345-eu-west-2/download"),
    ],
)
def test_real_identifier_shapes_stay_clean(field, value):
    assert not configuration_credentials(value, field)
