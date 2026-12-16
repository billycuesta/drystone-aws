"""Round three: review 13f findings R1 to R6 and N1, plus the live false-positive guards."""

import time

import pytest

from drystone.ai.safety import configuration_credentials

PW = "Sup3rS3cretPw"
Z = "Zx9QpL2mWk7R"


def boot(text):
    return configuration_credentials(text, "", script=True)


def var(value, field):
    return configuration_credentials(value, field)


# R1: no shell expansion in single quotes, quoted heredocs, YAML and JSON.
R1 = [
    "export DB_PASSWORD='$ecretS3cret'",
    "PASSWORD='$Xk9Lm2Qp7Rt'",
    "cat > /etc/app.env <<'EOF'\nDB_PASSWORD=$Abc123def456\nEOF\n",
    'cat > /etc/app.env <<"EOF"\nDB_PASSWORD=$Abc123def456\nEOF\n',
    "cat > /etc/app.env <<-'EOF'\n\tDB_PASSWORD=$Abc123def456\n\tEOF\n",
    "#cloud-config\npassword: $Xk9Lm2Qp7Rt\n",
    '#cloud-config\nDB_PASSWORD: "$Abc123def456"\n',
    "#cloud-config\nAPI_TOKEN: '$ecretValue1'\n",
    '{"password":"$XZx9QpL2mWk7R"}',
    "export API_TOKEN='$ecretValue1'",
]


@pytest.mark.parametrize("text", R1)
def test_r1_literal_dollar_values_are_reported(text):
    assert boot(text)


@pytest.mark.parametrize(
    "text",
    [
        "export DB_PASSWORD=$DB_PASSWORD_FROM_SSM",
        'export DB_PASSWORD="$SSM_VALUE"',
        'export DB_PASSWORD="${SSM_VALUE}"',
        "export DB_PASSWORD=${SSM_VALUE}",
        "cat > /etc/app.env <<EOF\nDB_PASSWORD=$SSM_VALUE\nEOF\n",
        "ssm_value=$(cat /etc/x)\nexport DB_PASSWORD=$ssm_value\n",
    ],
)
def test_r1_real_references_stay_clean(text):
    assert not boot(text)


# R2 and R3: quoted values of hinted keys.
R2 = [
    'export DB_PASSWORD="${DB_PASSWORD:-Sup3rS3cretPw}"',
    'API_KEY="${X:+Sup3rS3cretPw}"',
    'DB_PASSWORD="${X}:Sup3rS3cretPw"',
    'DB_PASSWORD="$(cat /etc/x)Sup3rS3cretPw"',
    'CLIENT_SECRET="${X:=Zx9QpL2mWk7R}"',
    'export AUTH_TOKEN="${AUTH_TOKEN:-Sup3rS3cretPw}"',
    "SECRET_KEY='${X:-Sup3rS3cretPw}'",
]
R3 = [
    'export DB_PASSWORD="my secret Sup3rS3cretPw"',
    'DB_PASSWORD="a;b Sup3rS3cretPw"',
    "DB_PASSWORD='Sup3rS3cretPw;x'",
    'DB_PASSWORD="Sup3rS3cretPw,x"',
    'DB_PASSWORD: "Zx9 QpL2mWk7R"',
    'DB_PASSWORD="Zx9 QpL2mWk7R"',
    'DB_PASSWORD="Sup3rS3cretPw}x"',
]


@pytest.mark.parametrize("text", R2 + R3)
def test_r2_r3_quoted_value_is_reported(text):
    assert boot(text)


@pytest.mark.parametrize(
    "text",
    [
        'DB_PASSWORD="${DB_PASSWORD:-}"',
        'DB_PASSWORD="${X:-$Y}"',
        'DB_PASSWORD="${X:-${Y}}"',
        'DB_PASSWORD="$X"',
        'DB_PASSWORD="${X}"',
        'DB_PASSWORD="$(aws ssm get-parameter --name /app/db --with-decryption)"',
        'DB_PASSWORD=""',
    ],
)
def test_r2_r3_plain_references_stay_clean(text):
    assert not boot(text)


# R4: command line credentials.
R4 = [
    "curl -s \\\n  -u admin:Sup3rS3cretPw \\\n  https://api.example.com",  # gitleaks:allow
    'curl -H "X-Foo: bar" \\\n -u admin:Sup3rS3cretPw https://x',  # gitleaks:allow
    "curl -sSu admin:Sup3rS3cretPw https://x",  # gitleaks:allow
    "curl -su admin:Sup3rS3cretPw https://x",
    "curl -uadmin:Sup3rS3cretPw https://x",
    "curl --user=admin:Sup3rS3cretPw https://x",
    "curl --user admin:Sup3rS3cretPw https://x",
    'curl -u admin:"Sup3rS3cretPw" https://x',
    "curl -u admin:'Sup3rS3cretPw' https://x",  # gitleaks:allow
    'curl -u "admin:Sup3rS3cretPw" https://x',  # gitleaks:allow
    "curl -u :Sup3rS3cretPw https://x",
    "curl --proxy-user admin:Sup3rS3cretPw https://x",
    "curl --proxy-user=admin:Sup3rS3cretPw https://x",
    "wget --user admin --password Sup3rS3cretPw https://x/f",
    "wget --user=admin --password=Sup3rS3cretPw https://x/f",
    "wget --password 'Sup3rS3cretPw' https://x/f",
    'wget --password="Sup3rS3cretPw" https://x/f',
    "wget --http-password Sup3rS3cretPw https://x/f",
    "wget --ftp-password=Sup3rS3cretPw ftp://x/f",
    "wget --proxy-password Sup3rS3cretPw https://x/f",
    "curl --key-pass Sup3rS3cretPw --key k.pem https://x",
    "curl --key-pass=Sup3rS3cretPw https://x",
    "curl --oauth2-bearer Sup3rS3cretPw https://x",
    "curl --oauth2-bearer=Sup3rS3cretPw https://x",
    "X=$(curl -sSu admin:Sup3rS3cretPw https://x)",
    "wget \\\n  --password \\\n  Sup3rS3cretPw https://x",
]


@pytest.mark.parametrize("text", R4)
def test_r4_command_line_credentials(text):
    assert boot(text)


def test_r4_marker_covers_only_the_password():
    text = "curl -sSu admin:" + PW + " https://x"
    (record,) = boot(text)
    assert text[record.position : record.position + record.length] == PW


@pytest.mark.parametrize(
    "text",
    [
        "curl -u $USER:$PASS https://x",
        "curl -u admin:$PASS https://x",
        "curl --user admin https://x",
        "wget --password=$PASS https://x",
        "curl --oauth2-bearer $TOKEN https://x",
        "curl -sSL -o /tmp/f https://x",
        "wget --user admin https://x/f",
    ],
)
def test_r4_references_and_user_only_stay_clean(text):
    assert not boot(text)


# R5: hint names.
R5_FIELDS = [
    "DB_PASS", "PASS", "PWD", "DB_PWD", "MYSQL_PWD", "PGPASS", "PASSPHRASE", "PSK", "CREDS",
    "SALT", "HMAC", "SESSION_KEY", "SIGNING_KEY", "ENCRYPTION_KEY", "LICENSE_KEY",
    "ACCESS_KEY", "AUTH_KEY", "DB_PW", "dbPass", "CRED",
]  # fmt: skip


@pytest.mark.parametrize("field", R5_FIELDS)
def test_r5_variable_names_are_hinted(field):
    assert var(PW, field)


@pytest.mark.parametrize("field", ["CONNECTION_STRING", "DATABASE_URL", "REDIS_URL", "MONGO_URI"])
def test_r5_url_like_names_hint_a_secret_looking_value(field):
    assert var(PW, field)
    assert var("redis://:" + PW + "@h:6379", field)
    assert var("https://h.example.com/x?token=" + PW, field)


@pytest.mark.parametrize("field", ["CONNECTION_STRING", "DATABASE_URL", "REDIS_URL", "MONGO_URI"])
@pytest.mark.parametrize(
    "value",
    [
        "https://api.example.com/v1",
        "postgres://db.internal:5432/app",
        "redis://cache.internal:6379/0",
        "mongodb://mongo-1.internal:27017/app",
        "localhost:5432",
        "db-host",
    ],
)
def test_r5_url_like_names_stay_clean_without_userinfo(field, value):
    assert not var(value, field)


@pytest.mark.parametrize(
    "text",
    [
        "export DB_PASS=" + PW,
        "MYSQL_PWD=" + PW,
        "export PGPASS=" + PW,
        'export PSK="' + PW + '"',
        "export SESSION_KEY=" + PW,
        "SALT: " + PW,
        "DATABASE_URL=" + PW,
    ],
)
def test_r5_boot_assignments(text):
    assert boot(text)


@pytest.mark.parametrize(
    "text",
    [
        "export BYPASS=true",
        "export COMPASS=north",
        "export PASS_THROUGH=true",
        "export PWD=/opt/app",
        "export SALT_ROUNDS=10",
        "export DB_PASS=$DB_PASS_FROM_SSM",
        "export HMAC_ENABLED=true",
        "PASS=false",
        "echo pass: ok",
    ],
)
def test_r5_unrelated_names_stay_clean(text):
    assert not boot(text)


def test_r5_pwd_as_a_working_directory_stays_clean():
    assert not var("/var/task", "PWD")


# R6: userinfo.
R6 = [
    "redis://:Sup3rS3cretPw@h:6379",
    "rediss://:Sup3rS3cretPw@h:6379/0",
    "amqp://:Sup3rS3cretPw@h",
    "mongodb://Sup3rS3cretPw@h/db",
    "https://Sup3rS3cretPw@h/x",
]


@pytest.mark.parametrize("url", R6)
def test_r6_userinfo_forms(url):
    for records in (boot("curl " + url), var(url, "SOME_ENDPOINT"), var(url, "")):
        assert records
    (record,) = boot(url)
    assert PW in url[record.position : record.position + record.length]


@pytest.mark.parametrize(
    "url",
    [
        "redis://$REDIS_PASSWORD@h",
        "redis://:$REDIS_PASSWORD@h",
        "ssh://git@github.com/org/repo",
        "sftp://deploy@host/path",
        "postgres://app@db.internal/app",
        "https://example.com/a@b",
    ],
)
def test_r6_references_and_plain_users_stay_clean(url):
    assert not boot("echo " + url)


# N1: webhook and token path shapes.
TOKEN20 = "rZIZfR7rEqjUgWn45jTS"  # gitleaks:allow
N1 = [
    "API_URL=https://api.example.com/v1/" + TOKEN20,
    "HOOK_URL=https://example.com/hooks/" + TOKEN20,
    "TEAMS_URL=https://outlook.office.com/webhook/" + TOKEN20,
    "TEAMS_URL=https://outlook.office.com/webhookb2/" + TOKEN20,
    "curl -s https://example.com/hooks/" + TOKEN20,
    "curl -s https://example.com/webhook/" + "a1" * 16,
    "curl -s https://example.com/token/" + "0f" * 20,
    "curl -s https://example.com/secret/" + "0f" * 16,
    "curl -s https://hooks.slack.com/triggers/T0/1/" + TOKEN20 + "xyz1",
    "curl -s https://hooks.slack.com/workflows/T0/A1/" + TOKEN20 + "xyz1",
]


@pytest.mark.parametrize("text", N1)
def test_n1_path_tokens(text):
    assert boot(text)


@pytest.mark.parametrize(
    "text",
    [
        "curl -O https://example.com/Linux2023Kernel",
        "curl -O https://example.com/releases/Download20240101Report",
        "curl -O https://example.com/photos/IMG20240101DSC0001.jpg",
        "curl -s https://example.com/api/v1/organizations/123456789012",
        "curl -s https://example.com/hooks/" + "a1" * 4,
        "curl -s https://example.com/objects/" + "0f" * 20,
        "curl -s https://sqs.eu-west-1.amazonaws.com/123456789012/user-files-queue",
    ],
)
def test_n1_ordinary_paths_stay_clean(text):
    assert not boot(text)


# Live canonical false-positive guards, through the collector argument conventions.
IMDS = "http://169.254.169.254/latest/"
LIVE_BOOT = (
    "#!/bin/bash\n"
    'TOKEN=$(curl -sX PUT "' + IMDS + 'api/token" '
    '-H "X-aws-ec2-metadata-token-ttl-seconds: 21600")\n'
    'INSTANCE_ID=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" ' + IMDS + "meta-data/instance-id)\n"
    'PRIVATE_IP=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" ' + IMDS + "meta-data/local-ipv4)\n"
    "wget https://downloads.mitmproxy.org/10.2.4/mitmproxy-10.2.4-linux-x86_64.tar.gz\n"
)
LIVE_FIELDS = {
    "AGENT_RUNTIME_ARN": "arn:aws:bedrock-agentcore:eu-west-1:123456789012:runtime/"
    "my_agent_runtime-aB3dE5gH7k",
    "USER_FILES_BUCKET": "drystone-user-files-eu-west-1-a1b2c",
    "KNOWLEDGE_BUCKET": "drystone-knowledge-base-eu-west-1-a1b2c",
    "PAGER_SECRET_NAME": "acme/pager",
    "RUNNER_SECRET_NAME": "acme/runner",
    "S3_BUCKET_NAME": "drystone-artifacts-prod",
    "ACMESCAN_QUEUE_URL": "https://sqs.eu-west-1.amazonaws.com/123456789012/acmescan-scan-queue",
    "SECRET_ARN": "arn:aws:secretsmanager:eu-west-1:123456789012:secret:acme/pager-AbCdEf",
}


def test_live_boot_data_has_zero_markers():
    assert boot(LIVE_BOOT) == []


@pytest.mark.parametrize("field", sorted(LIVE_FIELDS))
def test_live_variables_have_zero_markers(field):
    assert var(LIVE_FIELDS[field], field) == []


def test_live_bucket_lengths_are_35_and_39():
    assert len(LIVE_FIELDS["USER_FILES_BUCKET"]) == 35
    assert len(LIVE_FIELDS["KNOWLEDGE_BUCKET"]) == 39


# Performance.
@pytest.mark.parametrize(
    "text",
    [
        "a-" * 32768,
        "x_password_" * 5958,
        "password_a" * 6554,
        "curl " * 13108,
        "curl -u " * 8192,
        "curl " + "-u" * 32768,
        "curl -" + "s" * 65000,
        "PASS=" + '"a=' * 21000,
        "DB_PASSWORD='\"a=" * 4096,
        'DB_PASSWORD="' + "a " * 32000,
        "https://" + "a@" * 32000,
        "redis://" + ":a" * 32000,
        "https://h/" + "aB3" * 21000,
        "https://h/hooks/" + "a1" * 32000,
        "x\\\n" * 32000,
        "<<'EOF'\n" * 8000,
        "$x " * 20000,
        "a=$(" * 16000,
    ],
)
@pytest.mark.parametrize("script", [True, False])
def test_pathological_64k_inputs_finish_within_a_second(text, script):
    text = text[:65536]
    started = time.monotonic()
    configuration_credentials(text, "PASS", script=script)
    assert time.monotonic() - started < 1.0
