"""Adversarial corpus: a real synthetic secret next to a shape the detector exempts."""

import itertools
import json

import pytest

from drystone.ai.safety import configuration_credentials

SECRETS = ("Sup3rS3cretPw", "abcDEF123ghiJKL", "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb")
TOKEN = SECRETS[2]
NAMES = ("DB_PASSWORD", "API_KEY", "PGPASSWORD", "AUTH_TOKEN")


def _shell_cases():
    for name, secret in itertools.product(NAMES, SECRETS[:2]):
        yield f"{name}=$(echo {secret})"
        yield f'export {name}=$(echo -n "{secret}" | base64 -d)'
        yield f'export {name}="$(printf %s {secret})"'
        yield f"{name}=$(cat /etc/x; echo {secret})"
        yield f"{name}=$(curl --data {secret} https://example.invalid)"
        yield f"TOKEN=$(curl -s http://169.254.169.254/latest/api/token)\n{name}={secret}"
        yield f'curl -H "X-aws-ec2-metadata-token: $TOKEN" http://h/x\n{name}={secret}'
        yield f'{name}="${{HOME}}"{secret}'


def _url_cases():
    hosts = (
        "https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/",
        "https://discord.com/api/webhooks/100000000000000000/",
        "https://api.telegram.org/bot123456789:",
        "https://example.invalid/bot/",
        "https://example.invalid/v1/",
    )
    for host in hosts:
        yield f"{host}{TOKEN}"
        yield f"curl -s {host}{TOKEN}/send"
        yield f"secret={host}{TOKEN}"
        yield f"token: {host}{TOKEN}"
        yield f"password={host}{TOKEN}"
    yield f"https://example.invalid/file?token={SECRETS[0]}"
    yield f"https://example.invalid/file?X-Amz-Security-Token={TOKEN}"
    yield f"https://example.invalid/f?X-Amz-Signature={TOKEN}"
    yield f"https://user:{SECRETS[0]}@example.invalid/x"
    yield f"postgres://app:{SECRETS[1]}@db.example.invalid/app"
    yield f"https://example.invalid/?api_key={SECRETS[1]}"


def _arn_cases():
    for secret in (TOKEN + "ZZ3aF9dK2"[:8],):
        yield f"X_ARN=arn:aws:x:::{secret}"
        yield f"arn:aws:s3:::bucket-name/{secret}"
        yield f"arn:aws:iam::867530912345:role/{secret}"
    yield f"password=arn:aws:s3:::{SECRETS[0]}"
    yield "password=arn:aws:x:::fake-example-value"


CASES = [*_shell_cases(), *_url_cases(), *_arn_cases()]


@pytest.mark.parametrize("text", CASES)
def test_secret_beside_exempt_shape_in_script(text):
    assert configuration_credentials(text, script=True)


@pytest.mark.parametrize("text", CASES)
def test_secret_beside_exempt_shape_in_plain_text(text):
    assert configuration_credentials(text)


@pytest.mark.parametrize("text", CASES)
def test_secret_beside_exempt_shape_in_json(text):
    assert configuration_credentials(json.dumps({"UserData": text}))


@pytest.mark.parametrize(
    "key,value",
    [
        (key, value)
        for key in ("SECRET_ID", "PASSWORD_URL", "DB_PASSWORD_ARN", "SECRET_BUCKET", "TOKEN")
        for value in (
            "https://sqs.us-east-1.amazonaws.com/867530912345/some-queue",
            "i-0123456789abcdef0",
            "my-bucket-name-12345",
            "arn:aws:iam::867530912345:role/Admin",
            "$uperS3cretPw",
            "$(echo hunter2hunter2)",
            "pw://Sup3rS3cr3t",
        )
        # A word-like name in SECRET_ID is a secret reference by design (ticket 24b item 4).
        if not (key == "SECRET_ID" and value == "my-bucket-name-12345")
    ],
)
def test_hinted_field_with_identifier_shaped_secret(key, value):
    assert configuration_credentials(value, key)


def test_corpus_has_at_least_200_cases():
    assert len(CASES) * 3 >= 200


@pytest.mark.parametrize(
    "field,value",
    [
        ("INSTANCE_BUCKET", "my-bucket-name-12345"),
        ("DATA_BUCKET_NAME", "prjxyz-blkfm-867530912345-eu-west-2"),
        ("QUEUE_ARN", "arn:aws:sqs:us-east-1:867530912345:orders"),
        ("TOPIC_ARN", "arn:aws:sns:us-east-1:867530912345:alerts"),
        ("ORDERS_URL", "https://sqs.us-east-1.amazonaws.com/867530912345/orders"),
        ("ORDERS_QUEUE_URL", "https://sqs.us-east-1.amazonaws.com/867530912345/orders"),
        ("API_ENDPOINT", "https://api.example.invalid/v1"),
        ("AWS_REGION", "us-east-1"),
        ("INSTANCE_ID", "i-0123456789abcdef0"),
    ],
)
def test_live_identifier_fields_give_no_marker(field, value):
    assert not configuration_credentials(value, field)


def test_imdsv2_snippet_gives_no_marker():
    snippet = (
        'TOKEN=$(curl -X PUT "http://169.254.169.254/latest/api/token" '
        '-H "X-aws-ec2-metadata-token-ttl-seconds: 21600")\n'
        'INSTANCE_ID=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" '
        "http://169.254.169.254/latest/meta-data/instance-id)\n"
    )
    assert not configuration_credentials(snippet, script=True)
    assert not configuration_credentials(snippet)
