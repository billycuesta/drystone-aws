"""Third round: the exact IMDSv2 line and ARN shapes seen on a real account."""

import pytest

from drystone.ai.safety import configuration_credentials

U = "http://169.254.169.254/latest/api/token"
TTL = "X-aws-ec2-metadata-token-ttl-seconds: 21600"
RANDOM = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"
B64 = RANDOM + "Z3aF9dK2"
CANONICAL = f'TOKEN=$(curl -X PUT "{U}" -H "{TTL}")'
GET = "http://169.254.169.254/latest/meta-data/instance-id"
ID_LINE = f'INSTANCE_ID=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" {GET})'


def _fetch_variants():
    yield CANONICAL
    yield f'TOKEN=$(curl -X POST "{U}" -H "{TTL}")'
    yield f'TOKEN=$(curl -X GET "{U}" -H "{TTL}")'
    yield f"TOKEN=$(curl -s -S -f -L -X PUT '{U}' -H '{TTL}')"
    yield f'TOKEN=$(curl -sSfL -X PUT "{U}" -H "{TTL}" 2>/dev/null)'
    yield f'TOKEN=$(curl -X PUT "{U}" -H "{TTL}" -H "Accept: application/json")'
    yield f'TOKEN=$(curl -X PUT "{U}" -H "{TTL}" -H "Host: 169.254.169.254")'
    yield f'TOKEN=$(curl -X PUT "{U}" -H "X-aws-ec2-metadata-token-ttl-seconds: $TTL")'
    yield f'TOKEN=$(curl -X PUT "{U}" -H "X-aws-ec2-metadata-token-ttl-seconds: ${{TTL}}")'
    yield f'TOKEN=$(curl --connect-timeout 2 --retry 3 -X PUT "{U}" -H "{TTL}")'
    yield f'TOKEN=$(curl -sS -X PUT -H "{TTL}" "http://[fd00:ec2::254]/latest/api/token")'
    yield 'TOKEN=$(curl -X PUT -H "X-Request-Timeout: 30" http://localhost:8080/token)'
    yield 'TOKEN=$(wget -qO- --header "X-Request-Timeout: 30" https://example.invalid/token)'
    yield f'TOKEN="$(curl -X PUT "{U}" -H "{TTL}")"'
    yield f'TOKEN=`curl -X POST "{U}" -H "{TTL}"`'


@pytest.mark.parametrize("line", list(_fetch_variants()))
@pytest.mark.parametrize(
    "template",
    [
        "{}\n",
        "{}\r\n",
        "#!/bin/bash\n{}\n" + ID_LINE + "\n",
        "#!/bin/bash\n  {}  \nINSTANCE_ID=$(curl -s " + GET + ")\n",
        "{}\n" + ID_LINE + "\necho done\n",
    ],
)
def test_imds_line_is_clean_with_and_without_surrounding_lines(line, template):
    assert not configuration_credentials(template.format(line), "", script=True)
    assert not configuration_credentials(template.format(line), "UserData", script=True)


@pytest.mark.parametrize("line", list(_fetch_variants()))
@pytest.mark.parametrize(
    "secret",
    [
        "export DB_PASSWORD=Sup3rS3cretPw",
        f"export API_TOKEN={RANDOM}",
        "export PGPASSWORD=$(echo hunter2hunter2)",
    ],
)
def test_real_secret_after_the_imds_line_is_still_detected(line, secret):
    text = f"#!/bin/bash\n{line}\n{ID_LINE}\n{secret}\n"
    assert configuration_credentials(text, "", script=True)


@pytest.mark.parametrize(
    "command",
    [
        f'curl -H "Authorization: Bearer {RANDOM}" https://example.invalid/token',  # gitleaks:allow
        'curl -H "Authorization: Bearer abcdef123456" https://example.invalid/token',
        (
            'curl -H "Authorization: Basic dXNlcjpwYX'
            'Nzd29yZA==" https://example.invalid/token'  # gitleaks:allow
        ),
        (
            'curl -H "X-Api-Key: 5f4dcc3b5aa765d61d832'  # gitleaks:allow
            '7deb882cf99" https://example.invalid/token'  # gitleaks:allow
        ),
        f'curl -H "X-Api-Key: {B64}" https://example.invalid/token',  # gitleaks:allow
        'curl -H "X-Api-Key: abc123def456" https://example.invalid/token',  # gitleaks:allow
        'curl -H "X-Foo: abc123def456" https://example.invalid/token',
        'curl -H "Cookie: session=abc123def456" https://example.invalid/token',
        "curl -u admin:Sup3rS3cretPw https://example.invalid/token",
        "curl https://admin:Sup3rS3cretPw@example.invalid/token",
        f"curl https://example.invalid/{RANDOM}/token",
        'curl -H "X-aws-ec2-metadata-token: literalValue123" ' + GET,
    ],
)
@pytest.mark.parametrize("wrap", ["TOKEN=$({})", "TOKEN=`{}`", "{}"])
def test_real_header_credentials_stay_detected(command, wrap):
    if wrap == "{}" and ("X-Foo" in command or "Cookie" in command):
        wrap = "TOKEN=$({})"  # a bare header literal has no rule outside a fetch
    assert configuration_credentials(wrap.format(command) + "\n", "", script=True)


@pytest.mark.parametrize(
    "value",
    [
        "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/Some_Agent_name-ab-AbC123dEf4",
        "arn:aws:bedrock-agentcore:eu-west-2:111122223333:runtime/my_agent_v2-Zx9Qw3Er7T",
        "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/acme_assistant_prod-k3J9xQ2mLp",
        "arn:aws:lambda:us-east-1:111122223333:function:Some_Function-Xy7Zk2Pq9R",
        "arn:aws:iam::111122223333:role/service-role/Some_Role-Xy7Zk2Pq9R",
        "arn:aws:iam::aws:policy/Some_Policy-Xy7Zk2Pq9R",
    ],
)
def test_valid_arn_with_random_looking_name_is_clean(value):
    assert len(value) <= 100
    assert not configuration_credentials(value, "AGENT_RUNTIME_ARN")
    assert not configuration_credentials(value, "APP_ARN")


@pytest.mark.parametrize(
    "value",
    [
        f"arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/{B64}",
        f"arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/{B64}/endpoint/x",
        f"arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/{B64}-x",
        "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/ghp_" + RANDOM + "abcd",
        "arn:aws:bedrock-agentcore:us-east-1:111122223333:runtime/AKIAIOSFODNN7EXAMPLE",
        f"arn:aws:x:::{RANDOM}",
        f"arn:aws:x:::{B64}",
        f"arn:aws:bedrock-agentcore:::{RANDOM}-Zx9Qw3Er7T",
        f"arn:aws:bedrock-agentcore:us-east-1::{RANDOM}-Zx9Qw3Er7T",
        f"arn:aws:bedrock-agentcore::111122223333:{RANDOM}-Zx9Qw3Er7T",
    ],
)
def test_arn_with_secret_segment_or_without_region_and_account_is_detected(value):
    assert configuration_credentials(value, "AGENT_RUNTIME_ARN")
    assert configuration_credentials(f"password={value}")


@pytest.mark.parametrize(
    "header",
    [
        "X-Foo: password=hunter2hunter2",  # gitleaks:allow
        "X-Foo: token=abc123def456",  # gitleaks:allow
        "X-Foo: api_key: abc123def456",  # gitleaks:allow
    ],
)
def test_header_value_with_a_secret_key_value_is_detected(header):
    assert configuration_credentials(
        f'TOKEN=$(curl -H "{header}" https://example.invalid/x)', "", script=True
    )
