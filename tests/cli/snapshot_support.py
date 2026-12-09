"""AWS test doubles shared by capture tests."""

from datetime import UTC, datetime

ACCOUNT = "123456789012"
NOW = datetime(2026, 10, 8, 12, 30, tzinfo=UTC)


class FakeSts:
    def __init__(self, *, account=ACCOUNT, error=None):
        self.account = account
        self.error = error

    def get_caller_identity(self):
        if self.error is not None:
            raise self.error
        return {"Account": self.account, "Arn": f"arn:aws:iam::{self.account}:user/auditor"}


class FakeSession:
    region_name = "us-east-1"

    def __init__(self, *, account=ACCOUNT, error=None):
        self.calls = []
        self.sts = FakeSts(account=account, error=error)

    def client(self, service, **_kwargs):
        self.calls.append(service)
        if service == "sts":
            return self.sts
        raise AssertionError(f"unexpected AWS call: {service}")

    def get_available_regions(self, service, partition_name="aws"):
        assert service == "ec2"
        assert partition_name == "aws"
        return ["us-east-1", "us-west-2"]
