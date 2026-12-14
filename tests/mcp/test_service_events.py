"""Synthetic saved service event notification evidence, through MCP."""

import pytest

from drystone.collect.aws.rds_event_subscriptions import topic_token
from tests.mcp.test_alert_chain import EAST, OWN_TOPIC, review, text_of, topic, topics
from tests.mcp.test_data_store_inventory import saved

KEY = "rds/event_subscriptions"
DS_KEY = "ds/event_topics"


@pytest.mark.parametrize("language", ["en", "es"])
def test_rds_event_pages_and_limits(tmp_path, language):
    own = {
        "enabled": True,
        "categories": ["failure"],
        "source_type": "db-instance",
        "source_count": 2,
        "topic": "own",
        "topic_token": topic_token(OWN_TOPIC),
    }
    external = {
        "enabled": False,
        "categories": [],
        "source_type": "db-cluster",
        "source_count": 0,
        "topic": "external",
        "topic_alias": "external-1",
    }
    entries = [
        saved(KEY, EAST, [own, external], "rds:DescribeEventSubscriptions"),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    first, *rest = text_of(read).split("\n")
    content = "\n".join([first, *rest])
    assert "2" in first
    assert "external-1" in content
    assert "confirmed" in content.lower() if language == "en" else "confirmad" in content.lower()
    assert OWN_TOPIC not in content
    assert not any(
        token in content for token in ("999999999999", "partner-topic", "private@example.com")
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_directory_service_topics_and_no_directory_region(tmp_path, language):
    own = {"enabled": True, "topic": "own", "topic_token": topic_token(OWN_TOPIC)}
    external = {"enabled": False, "topic": "external", "topic_alias": "external-account-a"}
    entries = [
        saved(
            DS_KEY,
            EAST,
            {"has_directories": True, "topics": [own, external]},
            "ds:DescribeDirectories",
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    content = text_of(read)
    first = content.split("\n")[0]
    assert "2" in first
    assert "external-account-a" in content
    assert ("confirmad" if language == "es" else "confirmed") in content.lower()
    assert OWN_TOPIC not in content
    assert "999999999999" not in content


@pytest.mark.parametrize("language", ["en", "es"])
def test_external_accounts_use_project_aliases(tmp_path, language):
    external_rds = {
        "enabled": True,
        "categories": [],
        "source_type": "db-instance",
        "source_count": 0,
        "topic": "external",
        "topic_account_id": "999999999999",
    }
    external_ds = {"enabled": True, "topic": "external", "topic_account_id": "999999999999"}
    entries = [
        saved(KEY, EAST, [external_rds], "rds:DescribeEventSubscriptions"),
        saved(
            DS_KEY,
            EAST,
            {"has_directories": True, "topics": [external_ds]},
            "ds:DescribeDirectories",
        ),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    content = text_of(read)
    assert content.count("external account A" if language == "en" else "cuenta externa A") >= 2
    assert "999999999999" not in content
    assert "external-account-1" not in content


def test_missing_rds_is_a_limit(tmp_path):
    _, _, read = review(tmp_path, "en", [], item="9.13")
    assert "not collected" in text_of(read).lower() or "not_collected" in text_of(read).lower()


@pytest.mark.parametrize("language", ["en", "es"])
def test_directory_filter_and_translated_page_one(tmp_path, language):
    entries = [
        saved(
            DS_KEY,
            EAST,
            {
                "has_directories": True,
                "topics": [
                    {"enabled": True, "topic": "own", "topic_token": topic_token(OWN_TOPIC)}
                ],
            },
            "ds:DescribeDirectories",
        ),
        topics([topic(OWN_TOPIC, confirmed=1)]),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    first = read(resource_type="directory", page=1)
    detail = read(resource_type="directory", page=2)
    assert ("regiones_con_directorios" if language == "es" else "regions_with_directories") in first
    assert ("sin_confirmación" if language == "es" else "unconfirmed") in first
    assert "Directory Service" in detail
    assert "resource_type must be a family" not in first + detail
    assert "directory" in read(resource_type="invalid")
    assert "family on item 9.8" not in read(resource_type="invalid")


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "bad",
    [
        {"TopicArn": OWN_TOPIC},
        {"TopicArn": OWN_TOPIC, "Subscriptions": None},
        {"TopicArn": OWN_TOPIC, "Subscriptions": [{"State": "confirmed", "Count": "1"}]},
        {"TopicArn": OWN_TOPIC, "Subscriptions": [{"State": "pending", "Count": 0}]},
        {"TopicArn": OWN_TOPIC, "Subscriptions": [{"State": "confirmed", "Count": -1}]},
        {"TopicArn": OWN_TOPIC, "Subscriptions": ["bad"]},
    ],
)
def test_malformed_matching_sns_is_not_checked_and_limited(tmp_path, language, bad):
    own = {
        "enabled": True,
        "categories": [],
        "source_type": "db-instance",
        "source_count": 0,
        "topic": "own",
        "topic_token": topic_token(OWN_TOPIC),
    }
    ds = {
        "has_directories": True,
        "topics": [{"enabled": True, "topic": "own", "topic_token": topic_token(OWN_TOPIC)}],
    }
    entries = [
        saved(KEY, EAST, [own], "rds:DescribeEventSubscriptions"),
        saved(DS_KEY, EAST, ds, "ds:DescribeDirectories"),
        topics([bad]),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    first = read(page=1)
    detail = read(page=2)
    assert "malformed" in first
    assert ("sin comprobar" if language == "es" else "not checked") in detail
    assert ("sin confirmación" if language == "es" else "no confirmed subscription") not in detail


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("sns_rows", [None, []])
def test_missing_or_failed_sns_is_not_checked(tmp_path, language, sns_rows):
    own = {
        "enabled": True,
        "categories": [],
        "source_type": "db-instance",
        "source_count": 0,
        "topic": "own",
        "topic_token": topic_token(OWN_TOPIC),
    }
    entries = [saved(KEY, EAST, [own], "rds:DescribeEventSubscriptions")]
    if sns_rows is not None:
        entries.append(
            saved(
                "sns/topic_subscriptions",
                EAST,
                None,
                "sns:ListSubscriptionsByTopic",
                "access_denied",
            )
        )
    _, _, read = review(tmp_path, language, entries, item="9.13")
    assert "sns/topic_subscriptions" in read(page=1)
    assert ("sin comprobar" if language == "es" else "not checked") in read(page=2)


@pytest.mark.parametrize("language", ["en", "es"])
def test_empty_valid_sns_subscription_list_is_unconfirmed(tmp_path, language):
    own = {
        "enabled": True,
        "categories": [],
        "source_type": "db-instance",
        "source_count": 0,
        "topic": "own",
        "topic_token": topic_token(OWN_TOPIC),
    }
    entries = [
        saved(KEY, EAST, [own], "rds:DescribeEventSubscriptions"),
        topics([topic(OWN_TOPIC)]),
    ]
    _, _, read = review(tmp_path, language, entries, item="9.13")
    assert ("sin confirmación" if language == "es" else "no confirmed subscription") in read(page=2)


@pytest.mark.parametrize("language", ["en", "es"])
def test_stale_phase_eight_claim_absent_from_alarm_page(tmp_path, language):
    _, _, read = review(tmp_path, language, [], item="9.8")
    content = text_of(read)
    assert ("pendiente de la fase 8" if language == "es" else "pending phase 8") not in content


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("error", ["privacy", "unreadable"])
def test_service_event_errors_are_withheld_not_raised(tmp_path, monkeypatch, language, error):
    from drystone.mcp import reading
    from drystone.privacy.gate import PrivacyLeakError

    def fail(*_args, **_kwargs):
        if error == "privacy":
            raise PrivacyLeakError("private@example.com")
        raise OSError("unreadable")

    monkeypatch.setattr(reading, "_service_event_pages", fail)
    _, _, read = review(tmp_path, language, [], item="9.13")
    content = read()
    assert "private@example.com" not in content
    if error == "privacy":
        assert ("privacy gate" if language == "en" else "puerta de privacidad") in content
    else:
        assert ("could not be read" if language == "en" else "No se pudo leer") in content
