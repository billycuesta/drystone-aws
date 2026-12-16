"""Residual false positives found on a real account, with the hostile twins that stay detected."""

import json

import pytest

from drystone.ai.safety import configuration_credentials

TOKEN_URL = "http://169.254.169.254/latest/api/token"
TTL = "X-aws-ec2-metadata-token-ttl-seconds: 21600"
META = "http://169.254.169.254/latest/meta-data/"
RANDOM = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"


def _imds_variants():
    for flags in ("", "-s ", "-sS ", "--silent ", "-fsS ", "-fsSL "):
        put = f'curl {flags}-X PUT "{TOKEN_URL}" -H "{TTL}"'
        yield f"TOKEN=`{put}`\n"
        yield f'TOKEN=`{put}` && curl {flags}-H "X-aws-ec2-metadata-token: $TOKEN" -v {META}\n'
        yield (
            f'TOKEN=`curl {flags}-X PUT \\\n  "{TOKEN_URL}" \\\n  -H "{TTL}"`\n'
            f'curl {flags}\\\n  -H "X-aws-ec2-metadata-token: $TOKEN" \\\n  {META}instance-id\n'
        )
        yield f'ID=`curl {flags}-H "X-aws-ec2-metadata-token: $TOKEN" {META}instance-id`\n'
        yield f'export TOKEN="`{put}`"\n'


@pytest.mark.parametrize("text", list(_imds_variants()))
def test_backtick_imds_fetch_is_a_reference(text):
    assert not configuration_credentials(text, script=True)
    assert not configuration_credentials(text)


@pytest.mark.parametrize(
    "text",
    [
        "DB_PASSWORD=`echo Sup3rS3cret`",
        'export DB_PASSWORD=`echo -n "Sup3rS3cret!" | base64 -d`',
        'export API_KEY="`printf %s abcDEF123ghiJKL`"',
        "PGPASSWORD=`echo s3cretValue`",
        "TOKEN=`cat /etc/x; echo syntheticPass`",
        "TOKEN=`curl --data syntheticPass https://example.invalid`",
        "TOKEN=`cat /etc/x | openssl base64 -d`",
        'TOKEN=`curl -H "X-aws-ec2-metadata-token: literalValue1" ' + META + "`",
    ],
)
def test_backtick_echo_printf_decoder_stays_a_credential(text):
    assert configuration_credentials(text, script=True)
    assert configuration_credentials(text)


@pytest.mark.parametrize(
    "line",
    [
        "wget https://downloads.mitmproxy.org/10.2.4/mitmproxy-10.2.4-linux-x86_64.tar.gz",
        "curl -fsSL https://get.docker.com | sh",
        "wget https://github.com/org/repo/releases/download/v1.2.3/tool_1.2.3_linux_amd64.tar.gz",
        "curl -LO https://dl.k8s.io/release/v1.29.1/bin/linux/amd64/kubectl.sha256",
        "yum install -y https://s3.amazonaws.com/ec2-downloads-windows/SSMAgent/latest/linux_amd64/amazon-ssm-agent.rpm",
        "rpm -Uvh https://dl.fedoraproject.org/pub/epel/epel-release-latest-8.noarch.rpm",
        "curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.7/install.sh | bash",
        "curl -fsSL https://deb.nodesource.com/setup_20.x | bash -",
        "pip install https://files.pythonhosted.org/packages/py3/r/requests/requests-2.31.0-py3-none-any.whl",
        "npm install -g @aws/some-tool@1.2.3 --registry https://registry.npmjs.org/",
        "curl -fsSL https://apt.releases.hashicorp.com/gpg "
        "| gpg --dearmor -o /usr/share/keyrings/hashicorp.gpg",
        'echo "deb [signed-by=/usr/share/keyrings/docker.gpg] '
        'https://download.docker.com/linux/ubuntu jammy stable" '
        "| tee /etc/apt/sources.list.d/docker.list",
        "dpkg -i https://example.invalid/pool/main/a/amazon-cloudwatch-agent-1.300032.0-linux-amd64.deb",
        "wget https://repo1.maven.org/maven2/org/example/some-library/1.2.3/some-library-1.2.3.jar",
    ],
)
def test_realistic_download_lines_are_clean(line):
    assert not configuration_credentials(line, script=True)
    assert not configuration_credentials(line, "UserData")


@pytest.mark.parametrize(
    "line",
    [
        f"pip install --index-url https://builder:{RANDOM}@pypi.example.invalid/simple pkg",
        f"wget https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/{RANDOM[:24]}",
        f"curl https://api.telegram.org/bot123456789:{RANDOM}abc/sendMessage",
        f"wget https://downloads.example.invalid/{RANDOM}/tool-1.2.3.tar.gz",
        f"wget https://downloads.example.invalid/{RANDOM}.tar.gz",
        f"wget https://downloads.example.invalid/{RANDOM}-1.2.3.zip",
        f"wget https://downloads.example.invalid/{RANDOM.lower()}",
        "curl https://downloads.example.invalid/abcdefghijklmnopqrstuvwxyzabcdefgh.sh",
        f"wget https://example.invalid/bot/{RANDOM}",
    ],
)
def test_random_path_segments_and_userinfo_stay_detected(line):
    assert configuration_credentials(line, script=True)


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/sample_agent-AbC123dEf4",
        "arn:aws:bedrock-agentcore:eu-west-2:111122223333:runtime/agent_one",
        "arn:aws-us-gov:lambda:us-gov-west-1:111122223333:function:sample",
        "arn:aws-cn:sqs:cn-north-1:111122223333:orders",
        "arn:aws:iam::111122223333:role/SyntheticRole",
        "arn:aws:iam::aws:policy/ReadOnlyAccess",
        "arn:aws:s3:::example-bucket/prefix/file.txt",
        "arn:aws:route53:::hostedzone/Z0123456789ABC",
        "arn:aws:cloudfront::111122223333:distribution/E1ABCDEFGHIJK",
        "arn:aws:organizations::111122223333:account/o-abc123def4/111122223333",
        "arn:aws:somenewservice:us-east-1:111122223333:thing/sample-thing",
    ],
)
def test_strict_arn_grammar_is_a_reference(arn):
    assert not configuration_credentials(arn, "AGENT_RUNTIME_ARN")


@pytest.mark.parametrize(
    "text,field",
    [
        (f"arn:aws:x:::{RANDOM}abcdefgh", "APP_ARN"),
        (f"arn:aws:bedrock-agentcore:::{RANDOM}abcdefgh", "APP_ARN"),
        (f"arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/{RANDOM}abcdefgh", "APP_ARN"),
        ("password=arn:aws:x:::fake-example-value", ""),
        ("password=arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/x", ""),
        ("arn:aws:thing:::needs-region-or-account", "DB_PASSWORD_ARN"),
        ("arn:azure:iam::111122223333:role/x", "DB_PASSWORD_ARN"),
        ("arn:aws:lambda:mars-1:111122223333:function:x", "DB_PASSWORD_ARN"),
        ("arn:aws:lambda:us-east-1:1111:function:x", "DB_PASSWORD_ARN"),
        ("arn:aws:lambda:us-east-1:111122223333:", "DB_PASSWORD_ARN"),
    ],
)
def test_malformed_or_secret_shaped_arn_stays_detected(text, field):
    assert configuration_credentials(text, field)


@pytest.mark.parametrize(
    "field,value",
    [
        ("DB_SECRET_NAME", "prod/db/credentials"),
        ("PAGER_SECRET_NAME", "acme/pager"),
        ("RUNNER_SECRET_ID", "acme/runner"),
        (
            "APP_SECRET_ARN",
            "arn:aws:secretsmanager:us-east-1:111122223333:secret:acme/runner-AbCdEf",
        ),
        ("API_PARAMETER_NAME", "/prod/api/token-name"),
        ("API_PARAM_NAME", "/prod/api/key"),
        ("CONFIG_SSM_PATH", "/acme/prod/config"),
        ("APP_KEY_ID", "alias/acme-prod-key"),
        ("APP_KEY_ID", "1234abcd-12ab-34cd-56ef-1234567890ab"),
        ("APP_KEY_ID", "mrk-1234abcd12ab34cd56ef1234567890ab"),
        (
            "APP_KEY_ID",
            "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
        ),
        ("APP_KEY_ID", "arn:aws:kms:us-east-1:111122223333:alias/acme-prod-key"),
        ("APP_SECRET_NAME", "arn:aws:ssm:us-east-1:111122223333:parameter/acme/prod/config"),
        ("APP_SECRET_NAME", "prod/payments/stripe-api-credentials-production-eu-west-2.v3"),
        ("SECRET_NAME", "acme/pager"),
    ],
)
def test_secret_and_parameter_names_are_references(field, value):
    assert not configuration_credentials(value, field)
    assert not configuration_credentials(f"{field}={value}", script=True)
    assert not configuration_credentials(f'export {field}="{value}"', script=True)
    assert not configuration_credentials(json.dumps({field: value}))


@pytest.mark.parametrize(
    "field",
    [
        "DB_SECRET_NAME",
        "DB_SECRET_ID",
        "DB_SECRET_ARN",
        "DB_PARAMETER_NAME",
        "DB_PARAM_NAME",
        "DB_SSM_PATH",
        "DB_KEY_ID",
    ],
)
@pytest.mark.parametrize(
    "value",
    [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY12",
        "ghp_Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1BbZ3aF",  # gitleaks:allow
        "5f4dcc3b5aa765d61d8327deb882cf99",
        RANDOM,
        "Sup3rS3cretPw",
        "dGhpcyBpcyBhIHNlY3JldCB2YWx1ZQ==",
        "$uperS3cretPw",
        "$(echo hunter2hunter2)",
        "https://example.invalid/plain",
        "x" * 257,
    ],
)
def test_hostile_values_in_name_fields_stay_detected(field, value):
    assert configuration_credentials(value, field)
    if not value.startswith("$"):  # shell expansion is decided by the script rules
        assert configuration_credentials(f"{field}={value}", script=True)
