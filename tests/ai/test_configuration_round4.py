# ruff: noqa: E501
"""Round four: review 13g findings B1, B2, N-d and N-f, plus the live false-positive guards."""

import time

import pytest

from drystone.ai.safety import configuration_credentials

PW = "Sup3rS3cretPw"

R5_NAMES = [
    "DB_PASS",
    "MYSQL_PWD",
    "PGPASS",
    "SALT",
    "SESSION_KEY",
    "PASSPHRASE",
    "HMAC",
    "PASS",
    "PWD_X_PW",
    "API_PSK",
    "CREDS",
    "SIGNING_KEY",
    "ENCRYPTION_KEY",
    "LICENSE_KEY",
    "ACCESS_KEY",
    "AUTH_KEY",
    "db_pass",
    "dbPass",
    "sessionKey",
]
B2_NAMES = [
    "HMAC_KEY",
    "hmac_key",
    "hmacKey",
    "HmacKey",
    "JWT_HMAC_KEY",
    "PASS_PHRASE",
    "pass_phrase",
    "PASS-PHRASE",
    "DB_PASS_PHRASE",
    "PASS_WORD",
    "passPhrase",
    "dbPassphrase",
    "apiKey",
    "PASSCODE",
    "PASSKEY",
    "SECRETKEY",
    "PEPPER",
    "pepper",
    "passCode",
    "passKey",
    "secretKey",
    "dbPassPhrase",
    "hmacKeyValue"[:7],
]


def boot(text):
    return configuration_credentials(text, "", script=True)


def var(value, field):
    return configuration_credentials(value, field)


def wrappers(pair):
    return [
        f"Environment={pair}",
        f'Environment="{pair}"',
        f"Environment='{pair}'",
        f"[Service]\nEnvironment={pair}\nExecStart=/bin/app\n",
        f'[Service]\nEnvironment="A=1" "{pair}"\n',
        f'Environment="A=1 {pair}"',
        f"PassEnvironment={pair}",
        f"EnvironmentFile={pair}",
        f"docker run -e {pair} img",
        f"docker run --env {pair} img",
        f'docker run -e "{pair}" img',
        f"docker run --env={pair} img",
        f"ENV {pair}\n",
        f"export {pair}",
        f"env {pair} ./run",
    ]


B1_CASES = [w for n in R5_NAMES for w in wrappers(f"{n}={PW}")]


@pytest.mark.parametrize("text", B1_CASES)
def test_b1_inner_pair_is_reviewed(text):
    assert boot(text)


@pytest.mark.parametrize("text", wrappers("MODE=production") + wrappers("PWD=/opt/app"))
def test_b1_benign_inner_pairs_stay_clean(text):
    assert not boot(text)


B2_CASES = []
for _n in B2_NAMES:
    B2_CASES += [
        f"{_n}={PW}",
        f'{_n}="{PW}"',
        f"{_n}: {PW}",
        f'{_n}: "{PW}"',
        f'{{"{_n}": "{PW}"}}',
        f"export {_n}={PW}",
        f"Environment={_n}={PW}",
    ]


@pytest.mark.parametrize("text", B2_CASES)
def test_b2_review_word_names_in_boot(text):
    assert boot(text)


@pytest.mark.parametrize("name", B2_NAMES)
def test_b2_review_word_names_as_variable_fields(name):
    assert var(PW, name)


@pytest.mark.parametrize(
    "text",
    [
        "PASS_THROUGH=1",
        "HMAC_ENABLED=true",
        "SALT_ROUNDS=12",
        "PWD=/opt/app",
        "PASS_THROUGH=yes please",
    ],
)
def test_b2_guards_stay_clean(text):
    assert not boot(text)


@pytest.mark.parametrize("name", ["PASS", "DB_PASS", "APP_PWD", "APP_PASS", "MYSQL_PWD"])
@pytest.mark.parametrize("value", ["admin", "root", "toor1"])
def test_nd_short_unquoted_values(name, value):
    assert boot(f"{name}={value}")
    assert boot(f"export {name}={value}")


@pytest.mark.parametrize(
    "text", ["PWD=/opt/app", "PWD=ab", "PASS=ab", "SALT_ROUNDS=12", "PASS_THROUGH=1"]
)
def test_nd_guards(text):
    assert not boot(text)


BUCKETS = [
    "USER_FILES_BUCKET=acmeapp-user-files-dev-123456789012",
    "KNOWLEDGE_BUCKET=acmeapp-knowledge-dev-123456789012",
    "S3_BUCKET_NAME=acmeapp-knowledge-dev-123456789012",
    "export DATA_BUCKET=acmeapp-user-files-dev-123456789012",
    'KNOWLEDGE_BUCKET="acmeapp-knowledge-dev-123456789012"',
    "#cloud-config\nUSER_FILES_BUCKET: acmeapp-user-files-dev-123456789012\n",
]


@pytest.mark.parametrize("text", BUCKETS)
def test_nf_bucket_assignments_are_exempt(text):
    assert not boot(text)


def test_nf_non_bucket_names_keep_the_entropy_rule():
    assert boot("DATA_VALUE=acmeapp-user-files-dev-123456789012")


CANONICAL_BOOT = [
    'TOKEN=$(curl -sX PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")',
    'INSTANCE_ID=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/instance-id)',
    "wget https://downloads.mitmproxy.org/10.2.4/mitmproxy-10.2.4-linux-x86_64.tar.gz",
]


@pytest.mark.parametrize("text", [*CANONICAL_BOOT, "\n".join(CANONICAL_BOOT)])
def test_canonical_boot_stays_clean(text):
    assert not boot(text)


CANONICAL_VARIABLES = [
    (
        "arn:aws:bedrock-agentcore:us-east-1:123456789012:runtime/acmeapp_agent-AbCdEfGhIj",
        "AGENT_RUNTIME_ARN",
    ),
    ("acmeapp-user-files-dev-123456789012", "USER_FILES_BUCKET"),
    ("acmeapp-knowledge-dev-123456789012", "KNOWLEDGE_BUCKET"),
    ("acmeapp-knowledge-dev-123456789012", "S3_BUCKET_NAME"),
    ("acme/pager", "PAGER_SECRET_NAME"),
    ("acme/pager", "RUNNER_SECRET_NAME"),
    (
        "https://sqs.us-east-1.amazonaws.com/123456789012/acmescan-queue-dev-123456789012-us-east-1",
        "ACMESCAN_QUEUE_URL",
    ),
    ("arn:aws:secretsmanager:us-east-1:123456789012:secret:acme/pager-AbCdEf", "SECRET_ARN"),
    ("https://db.example.com:5432/app", "DATABASE_URL"),
    ("/opt/app", "PWD"),
    ("12", "SALT_ROUNDS"),
]


@pytest.mark.parametrize(("value", "field"), CANONICAL_VARIABLES)
def test_canonical_variables_stay_clean(value, field):
    assert not var(value, field)


def test_timing_64kb():
    for unit in ['Environment="DB_PASS=', "PASS=", 'PASSWORD="', "HMAC_KEY=", "A=" * 3]:
        data = (unit * (65536 // len(unit)))[:65536]
        for script in (False, True):
            start = time.perf_counter()
            configuration_credentials(data, "", script=script)
            assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize("text", ["PASS=false", "DB_PASS=true", "APP_PWD=none", "PASS=null"])
def test_nd_literal_words_stay_clean(text):
    assert not boot(text)
