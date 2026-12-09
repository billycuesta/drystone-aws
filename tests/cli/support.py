"""Fake AWS session for CLI command tests."""


class FakeSts:
    def get_caller_identity(self) -> dict:
        return {"Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/auditor"}


class FakeSession:
    region_name = "eu-west-1"

    def __init__(self, profile: str | None = None) -> None:
        self.profile = profile

    def client(self, service: str, **_: object) -> FakeSts:
        if service == "sts":
            return FakeSts()
        raise AssertionError(f"unexpected AWS service client: {service}")

    def get_available_regions(self, service: str, partition_name: str = "aws") -> list[str]:
        assert service == "ec2"
        assert partition_name == "aws"
        return ["eu-west-1", "us-east-1"]
