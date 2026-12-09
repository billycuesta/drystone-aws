"""Tests for the regional Access Analyzer and CloudTrail collectors."""

from drystone.collect.aws.accessanalyzer import AccessAnalyzerCollector
from drystone.collect.aws.cloudtrail import CloudTrailCollector
from drystone.collect.base import CollectionContext, run_collectors
from drystone.core.evidence import CollectionStatus

from ..conftest import FIXED_TIME, stubbed_client

ACCOUNT = "123456789012"


class RoutingSession:
    """Session stand-in that returns one stubbed client per region."""

    def __init__(self, clients):
        self._clients = clients

    def client(self, service_name=None, region_name=None, config=None, **kwargs):
        return self._clients[region_name]


def ctx_with_clients(clients, regions):
    return CollectionContext(
        session=RoutingSession(clients),
        account_id=ACCOUNT,
        partition="aws",
        regions=tuple(regions),
        clock=lambda: FIXED_TIME,
    )


class TestAccessAnalyzer:
    def test_pagination_merges_pages(self, session):
        client, stub = stubbed_client(session, "accessanalyzer", "eu-west-1")
        stub.add_response(
            "list_analyzers",
            {
                "analyzers": [
                    {
                        "arn": "arn:1",
                        "name": "a1",
                        "type": "ACCOUNT",
                        "createdAt": "2026-01-01T00:00:00+00:00",
                        "status": "ACTIVE",
                    }
                ],
                "nextToken": "t1",
            },
            {},
        )
        stub.add_response(
            "list_analyzers",
            {
                "analyzers": [
                    {
                        "arn": "arn:2",
                        "name": "a2",
                        "type": "ORGANIZATION",
                        "createdAt": "2026-01-02T00:00:00+00:00",
                        "status": "ACTIVE",
                    }
                ]
            },
            {"nextToken": "t1"},
        )
        entries = list(
            AccessAnalyzerCollector().collect(
                CollectionContext(
                    session=RoutingSession({"eu-west-1": client}),
                    account_id=ACCOUNT,
                    regions=("eu-west-1",),
                    clock=lambda: FIXED_TIME,
                )
            )
        )
        stub.assert_no_pending_responses()
        assert len(entries) == 1
        entry = entries[0]
        assert entry.status is CollectionStatus.collected
        assert entry.region == "eu-west-1"
        assert [dict(a)["name"] for a in entry.data] == ["a1", "a2"]

    def test_no_analyzer_is_collected_empty(self, session):
        client, stub = stubbed_client(session, "accessanalyzer", "eu-west-1")
        stub.add_response("list_analyzers", {"analyzers": []}, {})
        entry = list(
            AccessAnalyzerCollector().collect(
                CollectionContext(
                    session=RoutingSession({"eu-west-1": client}),
                    account_id=ACCOUNT,
                    regions=("eu-west-1",),
                    clock=lambda: FIXED_TIME,
                )
            )
        )[0]
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []

    def test_access_denied_classified(self, session):
        client, stub = stubbed_client(session, "accessanalyzer", "eu-west-1")
        stub.add_client_error(
            "list_analyzers",
            service_error_code="AccessDeniedException",
            service_message="no",
            http_status_code=403,
        )
        entry = list(
            AccessAnalyzerCollector().collect(
                CollectionContext(
                    session=RoutingSession({"eu-west-1": client}),
                    account_id=ACCOUNT,
                    regions=("eu-west-1",),
                    clock=lambda: FIXED_TIME,
                )
            )
        )[0]
        assert entry.status is CollectionStatus.access_denied
        assert entry.data is None

    def test_regional_run_produces_one_entry_per_region(self, session):
        clients, stubs = {}, {}
        for region in ("eu-west-1", "us-east-1"):
            client, stub = stubbed_client(session, "accessanalyzer", region)
            clients[region], stubs[region] = client, stub
            stub.add_response("list_analyzers", {"analyzers": []}, {})
        run_ctx = CollectionContext(
            session=RoutingSession(clients),
            account_id=ACCOUNT,
            regions=("eu-west-1", "us-east-1"),
            clock=lambda: FIXED_TIME,
        )
        snapshot = run_collectors(run_ctx, [AccessAnalyzerCollector()])
        pairs = sorted((e.key, e.region) for e in snapshot.entries)
        assert pairs == [
            ("accessanalyzer/analyzers", "eu-west-1"),
            ("accessanalyzer/analyzers", "us-east-1"),
        ]
        assert all(e.status is CollectionStatus.collected for e in snapshot.entries)


TRAIL_ARN = f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/main"


class TestCloudTrail:
    def _collector_ctx(self, session, region_clients, regions):
        return CollectionContext(
            session=RoutingSession(region_clients),
            account_id=ACCOUNT,
            regions=tuple(regions),
            clock=lambda: FIXED_TIME,
        )

    def _trail_row(self, home_region):
        return {
            "Name": "main",
            "TrailARN": TRAIL_ARN,
            "HomeRegion": home_region,
            "IsMultiRegionTrail": True,
            "IncludeGlobalServiceEvents": True,
        }

    def _stub_details(self, stub):
        stub.add_response("get_trail_status", {"IsLogging": True}, {"Name": TRAIL_ARN})
        stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": TRAIL_ARN,
                "EventSelectors": [{"IncludeManagementEvents": True}],
                "AdvancedEventSelectors": [],
            },
            {"TrailName": TRAIL_ARN},
        )

    def test_home_region_trail(self, session):
        client, stub = stubbed_client(session, "cloudtrail", "us-east-1")
        stub.add_response(
            "describe_trails",
            {"trailList": [self._trail_row("us-east-1")]},
            {"includeShadowTrails": True},
        )
        self._stub_details(stub)
        entry = CloudTrailCollector()._coverage_for_region(
            self._collector_ctx(session, {"us-east-1": client}, ["us-east-1"]), "us-east-1"
        )
        stub.assert_no_pending_responses()
        assert entry.status is CollectionStatus.collected
        row = dict(list(entry.data)[0])
        assert row["IsLogging"] is True
        assert row["HomeRegion"] == "us-east-1"
        assert list(row["EventSelectors"])[0]["IncludeManagementEvents"] is True

    def test_shadow_trail_uses_home_region_client(self, session):
        # Evaluated region eu-west-1 sees the shadow trail; status/selectors
        # must be fetched against the HOME region client (us-east-1).
        eu_client, eu_stub = stubbed_client(session, "cloudtrail", "eu-west-1")
        home_client, home_stub = stubbed_client(session, "cloudtrail", "us-east-1")
        eu_stub.add_response(
            "describe_trails",
            {"trailList": [self._trail_row("us-east-1")]},
            {"includeShadowTrails": True},
        )
        self._stub_details(home_stub)
        ctx = self._collector_ctx(
            session, {"eu-west-1": eu_client, "us-east-1": home_client}, ["eu-west-1"]
        )
        entry = CloudTrailCollector()._coverage_for_region(ctx, "eu-west-1")
        eu_stub.assert_no_pending_responses()
        home_stub.assert_no_pending_responses()  # detail calls went to home region
        assert entry.region == "eu-west-1"
        assert dict(list(entry.data)[0])["HomeRegion"] == "us-east-1"

    def test_zero_trails_is_collected_empty(self, session):
        client, stub = stubbed_client(session, "cloudtrail", "eu-west-1")
        stub.add_response("describe_trails", {"trailList": []}, {"includeShadowTrails": True})
        ctx = self._collector_ctx(session, {"eu-west-1": client}, ["eu-west-1"])
        entry = CloudTrailCollector()._coverage_for_region(ctx, "eu-west-1")
        assert entry.status is CollectionStatus.collected
        assert list(entry.data) == []

    def test_sub_call_failure_yields_no_partial_trails(self, session):
        client, stub = stubbed_client(session, "cloudtrail", "us-east-1")
        stub.add_response(
            "describe_trails",
            {"trailList": [self._trail_row("us-east-1"), self._trail_row("us-east-1")]},
            {"includeShadowTrails": True},
        )
        self._stub_details(stub)  # first trail fully collected
        stub.add_client_error(
            "get_trail_status",
            service_error_code="OperationNotPermitted",
            service_message="denied",
            http_status_code=400,
        )
        ctx = self._collector_ctx(session, {"us-east-1": client}, ["us-east-1"])
        entry = CloudTrailCollector()._coverage_for_region(ctx, "us-east-1")
        assert entry.status is CollectionStatus.error  # trail 1 data discarded
        assert entry.data is None
        assert entry.error_code == "OperationNotPermitted"

    def test_access_denied_classified(self, session):
        client, stub = stubbed_client(session, "cloudtrail", "eu-west-1")
        stub.add_client_error(
            "describe_trails",
            service_error_code="AccessDenied",
            service_message="no",
            http_status_code=403,
        )
        ctx = self._collector_ctx(session, {"eu-west-1": client}, ["eu-west-1"])
        entry = CloudTrailCollector()._coverage_for_region(ctx, "eu-west-1")
        assert entry.status is CollectionStatus.access_denied
