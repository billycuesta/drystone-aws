"""Fifth round: combined short options in fetch substitutions (-sX PUT and friends)."""

import pytest

from drystone.ai.safety import configuration_credentials

U = "http://169.254.169.254/latest/api/token"
M = "http://169.254.169.254/latest/meta-data/"
TTL = "X-aws-ec2-metadata-token-ttl-seconds: 21600"
RANDOM = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"
REAL = f'TOKEN=$(curl -sX PUT "{U}" -H "{TTL}")'
IDS = f'INSTANCE_ID=$(curl -s -H "X-aws-ec2-metadata-token: $TOKEN" {M}instance-id)\n'


@pytest.mark.parametrize("text", [REAL, REAL + "\n", f"#!/bin/bash\n{REAL}\n{IDS}"])
def test_exact_real_line_has_no_marker(text):
    assert len(configuration_credentials(text, "", script=True)) == 0


@pytest.mark.parametrize(
    "options",
    [
        f'-sX PUT "{U}" -H "{TTL}"',
        f'-XPUT "{U}" -H "{TTL}"',
        f'-sXPUT "{U}" -H "{TTL}"',
        f'-sSX PUT "{U}" -H "{TTL}"',
        f'-sSXPUT "{U}" -H "{TTL}"',
        f'-sSf -X PUT "{U}" -H "{TTL}"',
        f'-fsSL -X PUT "{U}" -H "{TTL}"',
        f'-sfL -X PUT "{U}" -H "{TTL}"',
        f'-k -s -X PUT "{U}" -H "{TTL}"',
        f'-I "{M}"',
        f'-sI "{M}"',
        f'--silent --show-error --fail --location -X PUT "{U}" -H "{TTL}"',
        f'--request PUT --header "{TTL}" "{U}"',
        f'--request=PUT --header="{TTL}" "{U}"',
        f'-sX PUT -H "{TTL}" --max-time 5 --connect-timeout 2 --retry 3 "{U}"',
        f'-sX PUT -m5 -H "{TTL}" "{U}"',
        f'-sS -H "{TTL}" -X PUT --url "{U}"',
        f'-H "{TTL}" "{U}" -sX PUT',
        f'-sSX POST -H "{TTL}" "{U}"',
        f'-sH "{TTL}" -X PUT "{U}"',
    ],
)
def test_curl_option_forms_are_a_read_only_fetch(options):
    assert not configuration_credentials(f"TOKEN=$(curl {options})", "", script=True)
    assert not configuration_credentials(f"TOKEN=`curl {options}`\n", "", script=True)
    assert not configuration_credentials(f'export TOKEN="$(curl {options})"\n', "", script=True)


@pytest.mark.parametrize(
    "options",
    [
        "-qO- https://example.invalid/token",
        "-q -O- https://example.invalid/token",
        "--quiet --output-document=- https://example.invalid/token",
        "-qO - https://example.invalid/token",
        "-q --tries=3 -O- https://example.invalid/token",
        "-q -t 3 -T 5 -O- https://example.invalid/token",
        '-qO- --header "X-Request-Timeout: 30" https://example.invalid/token',
    ],
)
def test_wget_option_forms_are_a_read_only_fetch(options):
    assert not configuration_credentials(f"TOKEN=$(wget {options})", "", script=True)


@pytest.mark.parametrize(
    "options",
    [
        "-sSLo /tmp/out https://example.invalid/x",
        "-o /dev/null https://example.invalid/x",
        "-O https://example.invalid/x",
    ],
)
def test_output_to_file_is_parsed_but_is_not_a_value_reference(options):
    # Nothing is captured, so the substitution is not treated as a fetched value.
    assert configuration_credentials(f"TOKEN=$(curl {options})", "", script=True) is not None


@pytest.mark.parametrize(
    "options",
    [
        "-u admin:Sup3rS3cretPw https://example.invalid/t",
        "-su admin:Sup3rS3cretPw https://example.invalid/t",
        "-sSu admin:Sup3rS3cretPw https://example.invalid/t",
        "-sSuadmin:Sup3rS3cretPw https://example.invalid/t",
        "--user admin:Sup3rS3cretPw https://example.invalid/t",
        "--user=admin:Sup3rS3cretPw https://example.invalid/t",
        f'-sX GET -H "Authorization: Bearer {RANDOM}" https://example.invalid/t',
        f'-sS -H "Authorization: Bearer {RANDOM}" https://example.invalid/t',
        "-sX POST -d password=Sup3rS3cretPw https://example.invalid/t",
        "-sXPOST --data password=Sup3rS3cretPw https://example.invalid/t",
        "-sdpassword=Sup3rS3cretPw https://example.invalid/t",
        "-sX POST --data-raw password=Sup3rS3cretPw https://example.invalid/t",
        f"--oauth2-bearer {RANDOM} https://example.invalid/t",
        f"-s --oauth2-bearer {RANDOM} https://example.invalid/t",
        "-sX PUT https://admin:Sup3rS3cretPw@example.invalid/t",
        f'-sSX PUT -H "X-Api-Key: 5f4dcc3b5aa765d61d8327deb882cf99" {U}',  # gitleaks:allow
        f'-sX PUT -H "X-aws-ec2-metadata-token: {RANDOM}" {U}',
    ],
)
def test_curl_flag_with_a_literal_credential_stays_detected(options):
    assert configuration_credentials(f"TOKEN=$(curl {options})", "", script=True)
    assert configuration_credentials(f"TOKEN=$(curl {options})\n" + IDS, "", script=True)


@pytest.mark.parametrize(
    "options",
    [
        "-qO- --password=Sup3rS3cretPw https://example.invalid/t",
        "-qO- --http-password=Sup3rS3cretPw https://example.invalid/t",
        "-qO- --http-password Sup3rS3cretPw https://example.invalid/t",
        "-qO- --user=admin --password=Sup3rS3cretPw https://example.invalid/t",
        "-qO- --post-data=password=Sup3rS3cretPw https://example.invalid/t",
        f'-qO- --header "Authorization: Bearer {RANDOM}" https://example.invalid/t',
        "-qO- https://admin:Sup3rS3cretPw@example.invalid/t",
    ],
)
def test_wget_flag_with_a_literal_credential_stays_detected(options):
    assert configuration_credentials(f"TOKEN=$(wget {options})", "", script=True)
