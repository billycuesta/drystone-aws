"""Tests for drystone.collect.session."""

import pytest

from drystone.collect.session import (
    GLOBAL_REGION_BY_PARTITION,
    drystone_version,
    make_client,
    resolve_region,
    retry_config,
)


class TestResolveRegion:
    @pytest.mark.parametrize(
        "partition,expected",
        [
            ("aws", "us-east-1"),
            ("aws-us-gov", "us-gov-west-1"),
            ("aws-cn", "cn-north-1"),
        ],
    )
    def test_global_maps_to_partition_endpoint(self, partition, expected):
        assert resolve_region("global", partition) == expected

    @pytest.mark.parametrize("partition", sorted(GLOBAL_REGION_BY_PARTITION))
    def test_concrete_regions_pass_through(self, partition):
        assert resolve_region("eu-west-1", partition) == "eu-west-1"

    def test_unknown_partition_raises(self):
        with pytest.raises(ValueError, match="unknown AWS partition"):
            resolve_region("global", "aws-outpost")


class TestMakeClient:
    def test_client_created_with_adaptive_retries(self, session):
        client = make_client(session, "iam", "global", "aws")
        retries = client.meta.config.retries
        assert retries["mode"] == "adaptive"
        assert retries["total_max_attempts"] == 11  # 10 retries + initial attempt
        assert client.meta.config.user_agent_extra == f"drystone/{drystone_version()}"

    def test_regional_client_keeps_region(self, session):
        client = make_client(session, "s3", "eu-west-1")
        assert client.meta.region_name == "eu-west-1"

    @pytest.mark.parametrize(
        "partition,endpoint_region",
        [
            ("aws", "us-east-1"),
            ("aws-us-gov", "us-gov-west-1"),
            ("aws-cn", "cn-north-1"),
        ],
    )
    def test_global_region_mapped_when_calling_session_client(self, partition, endpoint_region):
        captured = {}

        class FakeSession:
            def client(self, service_name, region_name, config, **kwargs):
                captured.update(service_name=service_name, region_name=region_name, config=config)
                return object()

        make_client(FakeSession(), "iam", "global", partition)
        assert captured["region_name"] == endpoint_region
        assert captured["config"].retries == {"mode": "adaptive", "max_attempts": 10}
        assert captured["config"].user_agent_extra == f"drystone/{drystone_version()}"

    def test_retry_config_is_a_valid_botocore_config(self):
        config = retry_config()
        assert config.retries == {"mode": "adaptive", "max_attempts": 10}
        assert drystone_version()  # never empty; "0.0.0" fallback when metadata missing
