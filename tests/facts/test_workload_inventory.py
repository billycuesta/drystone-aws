from datetime import date

from drystone.facts.workload_inventory import workload_inventory
from drystone.project.snapshots import RegionalCaptureEvidence
from tests.facts.test_tables import entry


def test_function_ages_use_utc_snapshot_date_not_wall_clock_or_collection_date():
    key = "inventory/lambda_functions"
    region = "eu-west-1"
    snapshot = "test-inventory"
    resources = [
        {"FunctionName": "newer", "LastModified": "2024-12-30T00:30:00+01:00"},
        {"FunctionName": "older", "LastModified": "2024-12-28T23:59:59Z"},
        {"FunctionName": "invalid-date", "LastModified": "unknown"},
        {"FunctionName": "legacy"},
    ]
    evidence = entry(key, region, {"count": len(resources), "resources": resources})
    fact = workload_inventory(
        {key: (RegionalCaptureEvidence(region, "collected", evidence, snapshot),)},
        (),
        snapshot_dates={snapshot: date(2024, 12, 30)},
        account_id="123456789012",
        partition="aws",
    )
    assert {row.resource: row.state for row in fact.workloads} == {
        row["FunctionName"]: "unknown" for row in resources
    }
    assert [(row.resource, row.event_date, row.days) for row in fact.signals] == [
        ("older", date(2024, 12, 28), 2),
        ("newer", date(2024, 12, 29), 1),
    ]
