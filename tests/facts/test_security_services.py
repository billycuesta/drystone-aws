"""Regional security presence is derived only from collected evidence."""

from datetime import UTC, datetime

import pytest

from drystone.core.evidence import EvidenceEntry
from drystone.facts.security_services import summarize_security_services

NOW = datetime(2025, 1, 1, tzinfo=UTC)
REGION = "us-east-1"


def entry(key, data, region=REGION, status="collected"):
    return EvidenceEntry(
        key=key,
        region=region,
        status=status,
        data=data if status == "collected" else None,
        api_calls=("ec2:DescribeVpcs",),
        collected_at=NOW,
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != "collected"
            else {}
        ),
    )


@pytest.mark.parametrize(
    ("key", "data", "service"),
    [
        ("guardduty/detectors", {"detectors": [{"Status": "ENABLED"}]}, "guardduty"),
        (
            "securityhub/hub",
            {"hub": {"HubArn": "arn"}, "enabled_standards": []},
            "securityhub",
        ),
        (
            "config/recorders",
            {
                "recorders": [{"name": "default"}],
                "recorder_status": [{"name": "default", "recording": True}],
            },
            "config",
        ),
        (
            "inspector2/account_status",
            {"accounts": [{"resourceState": {"ec2": {"status": "ENABLED"}}}]},
            "inspector",
        ),
        ("macie2/session", {"session": {"status": "ENABLED"}}, "macie"),
    ],
)
def test_collected_enabled_service(key, data, service):
    assert summarize_security_services([entry(key, data)])[REGION][service] == {"status": "enabled"}


@pytest.mark.parametrize(
    ("key", "data", "service"),
    [
        ("guardduty/detectors", {"detectors": []}, "guardduty"),
        ("securityhub/hub", {"hub": None, "enabled_standards": []}, "securityhub"),
        ("config/recorders", {"recorders": [], "recorder_status": []}, "config"),
        (
            "inspector2/account_status",
            {"accounts": [{"resourceState": {"ec2": {"status": "DISABLED"}}}]},
            "inspector",
        ),
        ("macie2/session", {"session": None}, "macie"),
    ],
)
def test_collected_disabled_service(key, data, service):
    assert summarize_security_services([entry(key, data)])[REGION][service] == {
        "status": "not_enabled"
    }


def test_suspended_guardduty_detector_is_not_enabled():
    result = summarize_security_services(
        [entry("guardduty/detectors", {"detectors": [{"Status": "SUSPENDED"}]})]
    )
    assert result[REGION]["guardduty"] == {"status": "not_enabled"}


def test_unrecognized_guardduty_detector_status_is_unknown():
    result = summarize_security_services(
        [entry("guardduty/detectors", {"detectors": [{"Status": "UNRECOGNIZED"}]})]
    )
    assert result[REGION]["guardduty"]["status"] == "unknown"
    assert result[REGION]["guardduty"]["reason"]


def test_stopped_config_recorder_is_not_enabled():
    result = summarize_security_services(
        [
            entry(
                "config/recorders",
                {
                    "recorders": [{"name": "default"}],
                    "recorder_status": [{"name": "default", "recording": False}],
                },
            )
        ]
    )
    assert result[REGION]["config"] == {"status": "not_enabled"}


def test_missing_inputs_are_unknown():
    result = summarize_security_services([entry("guardduty/detectors", {"detectors": []})])
    assert result[REGION]["macie"]["status"] == "unknown"
    assert result[REGION]["macie"]["reason"]
    assert result[REGION]["cloudtrail"]["covered"] is None
    assert result[REGION]["access_analyzer"]["exists"] is None
    assert result[REGION]["cloudtrail"]["reason"]
    assert result[REGION]["access_analyzer"]["reason"]


def test_denied_inputs_are_unknown_not_negative():
    result = summarize_security_services([entry("macie2/session", None, status="access_denied")])
    assert result[REGION]["macie"]["status"] == "unknown"
    assert result[REGION]["macie"]["reason"]


def test_inspector_transition_only_is_unknown():
    result = summarize_security_services(
        [
            entry(
                "inspector2/account_status",
                {"accounts": [{"resourceState": {"ec2": {"status": "ENABLING"}}}]},
            )
        ]
    )
    assert result[REGION]["inspector"]["status"] == "unknown"
    assert result[REGION]["inspector"]["reason"]


def test_multi_region_trail_covers_other_region():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": True,
                        "IsLogging": True,
                        "EventSelectors": [{"IncludeManagementEvents": True}],
                    }
                ],
            ),
            entry("accessanalyzer/analyzers", [], region="eu-west-1"),
        ]
    )
    assert result["eu-west-1"]["cloudtrail"] == {"covered": True}


def test_single_region_trail_does_not_cover_other_region():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": True,
                        "EventSelectors": [{"IncludeManagementEvents": True}],
                    }
                ],
            ),
            entry("cloudtrail/management_event_coverage", [], region="eu-west-1"),
        ]
    )
    assert result["eu-west-1"]["cloudtrail"] == {"covered": False}


def test_stopped_cloudtrail_is_not_active_coverage():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": False,
                        "EventSelectors": [{"IncludeManagementEvents": True}],
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"] == {"covered": False}


def test_trail_without_management_events_is_not_coverage():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": True,
                        "EventSelectors": [{"IncludeManagementEvents": False}],
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"] == {"covered": False}


def test_missing_cloudtrail_logging_state_is_unknown():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "EventSelectors": [{"IncludeManagementEvents": True}],
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"]["covered"] is None
    assert result[REGION]["cloudtrail"]["reason"]


def test_advanced_management_selector_counts_as_cloudtrail_coverage():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": True,
                        "AdvancedEventSelectors": [
                            {
                                "FieldSelectors": [
                                    {"Field": "eventCategory", "Equals": ["Management"]}
                                ]
                            }
                        ],
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"] == {"covered": True}


def test_advanced_data_only_selector_does_not_cover_cloudtrail_management_events():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": True,
                        "AdvancedEventSelectors": [
                            {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}]}
                        ],
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"] == {"covered": False}


def test_cloudtrail_default_selectors_cover_management_events():
    result = summarize_security_services(
        [
            entry(
                "cloudtrail/management_event_coverage",
                [
                    {
                        "HomeRegion": REGION,
                        "IsMultiRegionTrail": False,
                        "IsLogging": True,
                    }
                ],
            )
        ]
    )
    assert result[REGION]["cloudtrail"] == {"covered": True}


def test_config_status_must_match_a_collected_recorder():
    result = summarize_security_services(
        [
            entry(
                "config/recorders",
                {
                    "recorders": [{"name": "current"}],
                    "recorder_status": [{"name": "stale", "recording": True}],
                },
            )
        ]
    )
    assert result[REGION]["config"]["status"] == "unknown"
    assert result[REGION]["config"]["reason"]


def test_access_analyzer_existence_uses_collected_list():
    result = summarize_security_services([entry("accessanalyzer/analyzers", [{"name": "a"}])])
    assert result[REGION]["access_analyzer"] == {"exists": True}


def test_collected_empty_access_analyzer_list_means_no_analyzer():
    result = summarize_security_services([entry("accessanalyzer/analyzers", [])])
    assert result[REGION]["access_analyzer"] == {"exists": False}


def test_denied_cloudtrail_is_unknown_not_uncovered():
    result = summarize_security_services(
        [entry("cloudtrail/management_event_coverage", None, status="access_denied")]
    )
    assert result[REGION]["cloudtrail"]["covered"] is None
    assert result[REGION]["cloudtrail"]["reason"]


def test_inspector_missing_resource_status_is_unknown():
    result = summarize_security_services(
        [entry("inspector2/account_status", {"accounts": [{"resourceState": {}}]})]
    )
    assert result[REGION]["inspector"]["status"] == "unknown"


def test_paused_macie_session_is_not_enabled():
    result = summarize_security_services(
        [entry("macie2/session", {"session": {"status": "PAUSED"}})]
    )
    assert result[REGION]["macie"] == {"status": "not_enabled"}
