"""Customer-labelled AWS hosts must never reach an external backend unchanged."""

import pytest

from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate
from drystone.privacy.redact import hostname_leaks


@pytest.mark.parametrize(
    "host",
    [
        "acme-prod-logs.s3.amazonaws.com",
        "mydb.cluster-x.us-east-1.rds.amazonaws.com",
        "acme-elb-123.us-east-1.elb.amazonaws.com",
        "abc123.execute-api.us-east-1.amazonaws.com",
    ],
)
def test_customer_labelled_aws_hosts_are_redacted_and_blocked(host: str) -> None:
    assert Redactor().redact(host) == "<HOST_1>"
    assert hostname_leaks(host) == (host,)
    with pytest.raises(PrivacyLeakError, match="hostname"):
        privacy_gate(host)


@pytest.mark.parametrize("host", ["sts.amazonaws.com", "ec2.us-east-1.amazonaws.com"])
def test_public_aws_service_endpoints_remain_readable(host: str) -> None:
    assert Redactor().redact(host) == host
    assert hostname_leaks(host) == ()
    privacy_gate(host)


def test_existing_non_aws_customer_host_is_still_protected() -> None:
    host = "customer.example.org"
    assert Redactor().redact(host) == "<HOST_1>"
    assert hostname_leaks(host) == (host,)
    with pytest.raises(PrivacyLeakError, match="hostname"):
        privacy_gate(host)
