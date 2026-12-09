"""Security-service facts are deterministic and never infer absence from denied evidence."""

from datetime import UTC, datetime

from hypothesis import given
from hypothesis import strategies as st

from drystone.core.evidence import EvidenceEntry
from drystone.facts.security_services import summarize_security_services

NOW = datetime(2025, 1, 1, tzinfo=UTC)


def entry(key, region, data=None, status="collected"):
    return EvidenceEntry(
        key=key,
        region=region,
        status=status,
        data=data,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != "collected"
            else {}
        ),
    )


@given(st.lists(st.booleans(), min_size=1, max_size=10))
def test_any_enabled_detector_dominates_disabled_detectors(states):
    detectors = [{"Status": "ENABLED" if state else "DISABLED"} for state in states]
    result = summarize_security_services(
        [entry("guardduty/detectors", "us-east-1", {"detectors": detectors})]
    )
    assert result["us-east-1"]["guardduty"]["status"] == (
        "enabled" if any(states) else "not_enabled"
    )


@given(st.lists(st.booleans(), min_size=1, max_size=10))
def test_any_recording_config_recorder_dominates_stopped_recorders(states):
    result = summarize_security_services(
        [
            entry(
                "config/recorders",
                "us-east-1",
                {
                    "recorders": [{"name": str(i)} for i in range(len(states))],
                    "recorder_status": [
                        {"name": str(i), "recording": state} for i, state in enumerate(states)
                    ],
                },
            )
        ]
    )
    assert result["us-east-1"]["config"]["status"] == ("enabled" if any(states) else "not_enabled")


@given(st.permutations(("us-east-1", "eu-west-1", "ap-south-1")))
def test_entry_order_does_not_change_summary(regions):
    entries = [entry("accessanalyzer/analyzers", region, []) for region in regions]
    assert summarize_security_services(entries) == summarize_security_services(reversed(entries))


@given(st.sampled_from(("access_denied", "error", "service_disabled")))
def test_non_collected_service_is_never_negative(status):
    result = summarize_security_services([entry("securityhub/hub", "us-east-1", status=status)])
    assert result["us-east-1"]["securityhub"]["status"] == "unknown"
