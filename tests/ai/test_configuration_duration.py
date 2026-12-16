"""Fourth round: duration headers whose names contain a credential word."""

import pytest

from drystone.ai.safety import configuration_credentials

U = "http://169.254.169.254/latest/api/token"
M = "http://169.254.169.254/latest/meta-data/"
LINE = f'TOKEN=$(curl -X PUT "{U}" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")'
IDS = (
    f'INSTANCE_ID=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" {M}instance-id)\n'
    f'PRIVATE_IP=$(curl -H "X-aws-ec2-metadata-token: $TOKEN" {M}local-ipv4)\n'
)
BOOT = f"#!/bin/bash\n{LINE}\n{IDS}"


@pytest.mark.parametrize("text", [LINE, LINE + "\n", LINE + "\r\n", BOOT, BOOT + "echo done\n"])
def test_canonical_imds_line_and_boot_script_have_no_marker(text):
    assert len(configuration_credentials(text, "", script=True)) == 0
    assert len(configuration_credentials(text, "UserData", script=True)) == 0


@pytest.mark.parametrize(
    "secret",
    [
        "export DB_PASSWORD=Sup3rS3cretPw",  # gitleaks:allow
        "export API_TOKEN=Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb",  # gitleaks:allow
    ],
)
def test_trailing_real_secret_is_still_detected(secret):
    assert configuration_credentials(BOOT + secret + "\n", "", script=True)


@pytest.mark.parametrize(
    "header",
    [
        "X-aws-ec2-metadata-token-ttl-seconds: 21600",
        "X-aws-ec2-metadata-token-ttl-seconds:21600",
        "X-Token-Ttl: 300",
        "X-Auth-Token-Max-Age: 3600",
        "X-Session-Timeout: 30",
        "X-Key-Count: 3",
        "X-Secret-Version: 2",
        "X-Api-Key-Length: 32",
        "Retry-Count: 3",
    ],
)
def test_duration_headers_with_credential_words_are_clean(header):
    text = f'TOKEN=$(curl -X PUT "{U}" -H "{header}")\n'
    assert not configuration_credentials(text, "", script=True)


@pytest.mark.parametrize(
    "header",
    [
        "Authorization: Bearer Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb",
        "Authorization: 12345678",
        "X-Api-Key: 12345678",
        "X-Api-Key: 5f4dcc3b5aa765d61d8327deb882cf99",  # gitleaks:allow
        "X-Api-Key: Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1BbZ3aF9dK2",  # gitleaks:allow
        "X-Auth-Token: Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb",  # gitleaks:allow
        "X-Auth-Token: 123456",
        "X-aws-ec2-metadata-token: Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb",  # gitleaks:allow
        "X-aws-ec2-metadata-token: 12345678",
        "X-aws-ec2-metadata-token-ttl-seconds: 12345678",
        "X-aws-ec2-metadata-token-ttl-seconds: Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb",  # gitleaks:allow
        "X-Token-Ttl: abc123def456",  # gitleaks:allow
    ],
)
@pytest.mark.parametrize(
    "wrap", ['TOKEN=$(curl -H "{}" ' + U + ")", 'TOKEN=`curl -H "{}" ' + U + "`"]
)
def test_credential_headers_stay_detected(header, wrap):
    assert configuration_credentials(wrap.format(header) + "\n", "", script=True)
