"""Review findings on the reference exemptions: each hostile twin must stay detected."""

import pytest

from drystone.ai.safety import configuration_credentials

RANDOM = "Q8vY7C6wA9kPm5JdT2sFx4ZrNe3Hu1Bb"
UUID = "1234abcd-12ab-34cd-56ef-1234567890ab"


@pytest.mark.parametrize(
    "field", ["DB_SECRET_ID", "DB_SECRET_NAME", "DB_PARAMETER_NAME", "DB_SSM_PATH", "DB_SECRET_ARN"]
)
def test_key_uuid_is_a_reference_only_in_key_id_fields(field):
    assert configuration_credentials(UUID, field)
    assert configuration_credentials(f"{field}={UUID}", script=True)


@pytest.mark.parametrize("field", ["VAULT_SECRET_ID", "ROLE_SECRET_ID", "APPROLE_SECRET_NAME"])
@pytest.mark.parametrize("value", [UUID, "acme/pager"])
def test_vault_role_secret_ids_are_never_references(field, value):
    assert configuration_credentials(value, field)
    assert configuration_credentials(f"{field}={value}", script=True)


@pytest.mark.parametrize(
    "arn",
    [
        f"arn:aws:secretsmanager:us-east-1:111122223333:secret:{RANDOM}",
        f"arn:aws:ssm:us-east-1:111122223333:parameter/{RANDOM}x",
        f"arn:aws:kms:us-east-1:111122223333:alias/{RANDOM}",
        f"arn:aws:lambda:us-east-1:111122223333:function:{RANDOM}",
        f"arn:aws:sqs:us-east-1:111122223333:{RANDOM}",
    ],
)
def test_arn_with_random_resource_segment_is_not_a_reference(arn):
    assert configuration_credentials(arn, "APP_SECRET_ARN")
    assert configuration_credentials(f"APP_SECRET_ARN={arn}", script=True)


@pytest.mark.parametrize(
    "command",
    [
        "curl -s http://169.254.169.254/latest/meta-data/instance-id",
        "cat /etc/sample",
    ],
)
@pytest.mark.parametrize("quote", ['"', "'"])
def test_literal_glued_after_a_quoted_fetch_is_detected(command, quote):
    text = f"export TOKEN={quote}$({command}){quote}Sup3rS3cretPw"
    assert configuration_credentials(text, script=True)
    text = f"export TOKEN={quote}$({command}){quote}Sup3rS3cretPw\n"
    assert configuration_credentials(text)
    text = 'export TOKEN="$(curl -H "X-aws-ec2-metadata-token: $T" http://169.254.169.254/x)"Sup3rS3cretPw'
    assert configuration_credentials(text, script=True)
