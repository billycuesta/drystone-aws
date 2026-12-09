"""Identity Center visibility through the snapshot collector contract (stubbed only)."""

from dataclasses import replace

import pytest

from drystone.collect.aws import default_collectors
from drystone.collect.base import run_collectors
from drystone.core.evidence import CollectionStatus

from ..conftest import stubbed_client

KEY = "sso/instances"
FIRST = {"InstanceArn": "arn:aws:sso:::instance/ssoins-1111111111111111"}
SECOND = {"InstanceArn": "arn:aws:sso:::instance/ssoins-2222222222222222"}


def collect(ctx, session, setup):
    collectors = [collector for collector in default_collectors() if KEY in collector.produces]
    assert len(collectors) == 1, "Identity Center must have one full-snapshot collector"
    client, stub = stubbed_client(session, "sso-admin")
    setup(stub)

    class OneClient:
        def client(self, *, service_name, region_name, config):
            assert (service_name, region_name) == ("sso-admin", "us-east-1")
            return client

    snapshot = run_collectors(replace(ctx, session=OneClient()), collectors)
    stub.assert_no_pending_responses()
    (entry,) = snapshot.entries
    assert (entry.key, entry.region, entry.api_calls) == (KEY, "global", ("sso:ListInstances",))
    return entry


def test_combines_every_page_of_visible_instances(ctx, session):
    def setup(stub):
        stub.add_response("list_instances", {"Instances": [FIRST], "NextToken": "more"}, {})
        stub.add_response("list_instances", {"Instances": [SECOND]}, {"NextToken": "more"})

    entry = collect(ctx, session, setup)
    assert entry.status is CollectionStatus.collected
    assert entry.data == {"Instances": (FIRST, SECOND), "endpoint_region": "us-east-1"}


def test_complete_empty_listing_is_collected(ctx, session):
    entry = collect(ctx, session, lambda stub: stub.add_response("list_instances", {}, {}))
    assert entry.status is CollectionStatus.collected
    assert entry.data == {"Instances": (), "endpoint_region": "us-east-1"}


@pytest.mark.parametrize(
    ("code", "status", "first_page"),
    [
        ("AccessDeniedException", CollectionStatus.access_denied, False),
        ("ValidationException", CollectionStatus.error, False),
        ("InternalServerException", CollectionStatus.error, True),
    ],
)
def test_denied_or_unavailable_listing_never_becomes_empty_or_partial(
    ctx, session, code, status, first_page
):
    def setup(stub):
        params = {}
        if first_page:
            stub.add_response("list_instances", {"Instances": [FIRST], "NextToken": "more"}, {})
            params["NextToken"] = "more"
        stub.add_client_error("list_instances", service_error_code=code, expected_params=params)

    entry = collect(ctx, session, setup)
    assert entry.status is status
    assert entry.error_code == code
    assert entry.data is None
