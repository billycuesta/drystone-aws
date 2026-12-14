"""Security Hub not subscribed on finding_summary is service_disabled, not error."""

from drystone.collect.aws.detection_findings import FINDINGS_KEY
from drystone.core.evidence import CollectionStatus
from tests.collect.aws.test_detection_findings import no_config, no_guardduty, run, stubbed


def test_not_subscribed_security_hub_findings_are_service_disabled():
    hub, stub = stubbed("securityhub")
    stub.add_client_error(
        "get_findings",
        service_error_code="InvalidAccessException",
        service_message="Account is not subscribed to AWS Security Hub",
    )
    entry = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())[FINDINGS_KEY]

    assert entry.status is CollectionStatus.service_disabled
    assert entry.data is None


def test_other_invalid_access_on_security_hub_findings_stays_error():
    hub, stub = stubbed("securityhub")
    stub.add_client_error(
        "get_findings",
        service_error_code="InvalidAccessException",
        service_message="Something unexpected happened, retry may help",
    )
    entry = run(hub=(hub, stub), guard=no_guardduty(), config=no_config())[FINDINGS_KEY]

    assert entry.status is CollectionStatus.error
