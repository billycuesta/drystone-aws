from datetime import UTC, datetime

from drystone.core.evidence import CollectionStatus, EvidenceEntry
from drystone.facts.tables import Origin, region_status_table

NOW = datetime(2025, 1, 1, tzinfo=UTC)
REGIONS = (
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "ap-south-1",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "ca-central-1",
    "sa-east-1",
    "eu-south-1",
)
SCOPE = tuple(r for r in REGIONS if r != "ap-south-1")


def entry(key, region, data, status=CollectionStatus.collected):
    return EvidenceEntry(
        key=key,
        region=region,
        status=status,
        data=data,
        api_calls=("ec2:DescribeInstances",),
        collected_at=NOW,
        **(
            {"error_code": "AccessDenied", "error_message": "denied"}
            if status != CollectionStatus.collected
            else {}
        ),
    )


def enabled(*regions):
    return entry(
        "inventory/regions",
        "global",
        [{"RegionName": r, "OptInStatus": "opt-in-not-required"} for r in regions],
    )


def resources(key, region, *items):
    return entry(key, region, {"count": len(items), "resources": list(items)})


def make_view():
    entries = [enabled(*REGIONS)]
    entries += [
        resources(
            "inventory/ec2_instances",
            r,
            *([{"InstanceId": "i-1"}] if r in ("eu-west-1", "ap-south-1") else []),
        )
        for r in REGIONS
        if r != "us-east-1"
    ]
    entries.append(
        entry("inventory/ec2_instances", "us-east-1", None, CollectionStatus.access_denied)
    )
    return {(e.key, e.region): (e, "snap-1") for e in entries}


def test_region_status_table_summarizes_empty_and_out_of_scope_regions():
    table = region_status_table(make_view(), SCOPE)
    assert table.item_id == "1.3"
    assert table.columns == ("Region", "Status", "Resources")
    assert [row.cells[:2] for row in table.rows] == [
        ("eu-west-1", "collected"),
        ("us-east-1", "access_denied"),
    ]
    assert any(n.startswith("14 regions collected, none found:") for n in table.notes)
    assert (
        "1 regions outside the confirmed scope: ap-south-1 (resources in: ap-south-1)"
        in table.notes
    )
    assert all(Origin("snap-1", "inventory/regions", "global") in row.origins for row in table.rows)
    view = make_view()
    for row in table.rows:
        assert all(
            (origin.key, origin.region) in view
            and view[(origin.key, origin.region)][1] == origin.snapshot
            for origin in row.origins
        )


def test_region_status_table_without_scope_treats_enabled_regions_in_scope():
    table = region_status_table(make_view(), None)
    assert "ap-south-1" in [row.cells[0] for row in table.rows]
    assert not any("outside the confirmed scope" in n for n in table.notes)


def test_region_resource_matrix_drops_defaults_and_empty_regions():
    from drystone.facts.tables import region_resource_matrix

    base = make_view()
    entries = [base[("inventory/regions", "global")][0]]
    entries += [
        base[("inventory/ec2_instances", region)][0]
        for region in ("eu-west-1", "us-east-1", "ap-south-1")
    ]
    entries[0] = enabled("eu-west-1", "eu-west-2", "eu-west-3", "us-east-1", "ap-south-1")
    entries += [
        resources("inventory/ec2_instances", "eu-west-2"),
        resources("inventory/ec2_vpcs", "eu-west-2", {"VpcId": "vpc-d", "IsDefault": True}),
        resources(
            "inventory/ec2_security_groups", "eu-west-2", {"GroupName": "default", "VpcId": "vpc-d"}
        ),
        entry("inventory/lambda_functions", "eu-west-1", {"count": 3}),
        entry("inventory/ec2_volumes", "eu-west-3", None, CollectionStatus.error),
    ]
    view = {(e.key, e.region): (e, "snap-1") for e in entries}
    table = region_resource_matrix(view, SCOPE)
    assert table.item_id == "1.4"
    assert table.columns[0] == "Region"
    assert [row.cells[0] for row in table.rows] == ["eu-west-1", "eu-west-3", "us-east-1"]
    row1 = next(row for row in table.rows if row.cells[0] == "eu-west-1")
    assert row1.cells[table.columns.index("ec2_instances")] == "1"
    assert row1.cells[table.columns.index("lambda_functions")] == "3"
    row3 = next(row for row in table.rows if row.cells[0] == "eu-west-3")
    assert row3.status == "error"
    assert row3.cells[table.columns.index("ec2_volumes")] == "unknown"
    assert next(row for row in table.rows if row.cells[0] == "us-east-1").status == "access_denied"
    assert "ec2_security_groups" not in table.columns
    assert any("regions collected, none found:" in note for note in table.notes)
    assert any("outside the confirmed scope" in note for note in table.notes)
    for row in table.rows:
        assert row.origins
        assert all(
            (origin.key, origin.region) in view
            and view[(origin.key, origin.region)][1] == origin.snapshot
            for origin in row.origins
        )
        assert any(origin.region == row.cells[0] for origin in row.origins)
    assert Origin("snap-1", "inventory/ec2_volumes", "eu-west-3") in row3.origins


def test_network_inventory_tables_count_and_detail_without_exposure_claims():
    from datetime import UTC, datetime

    from drystone.core.evidence import EvidenceEntry
    from drystone.facts.tables import network_inventory_tables

    now = datetime(2025, 1, 1, tzinfo=UTC)

    def e(key, region, data, status=CollectionStatus.collected):
        return EvidenceEntry(
            key=f"ec2/{key}",
            region=region,
            data=data,
            status=status,
            api_calls=("ec2:DescribeVpcs",),
            collected_at=now,
            **(
                {"error_code": "Denied", "error_message": "denied"}
                if status != CollectionStatus.collected
                else {}
            ),
        )

    common = {
        "subnets": [],
        "route_tables": [],
        "internet_gateways": [],
        "nat_gateways": [],
        "egress_only_internet_gateways": [],
        "vpc_endpoints": [],
        "vpc_peering_connections": [],
        "transit_gateway_vpc_attachments": [],
    }
    entries = []

    def add_region(region, vpcs, **overrides):
        data = {**common, **overrides}
        entries.extend(e(k, region, v) for k, v in data.items())
        entries.append(e("vpcs", region, vpcs))

    add_region(
        "us-east-1",
        [
            {"VpcId": "vpc-a", "CidrBlock": "10.0.0.0/16", "IsDefault": False},
            {"VpcId": "vpc-d", "CidrBlock": "172.31.0.0/16", "IsDefault": True},
        ],
        subnets=[
            {"SubnetId": "subnet-pub", "VpcId": "vpc-a", "CidrBlock": "10.0.1.0/24"},
            {"SubnetId": "subnet-iso", "VpcId": "vpc-a", "CidrBlock": "10.0.2.0/24"},
            {"SubnetId": "subnet-d", "VpcId": "vpc-d"},
        ],
        nat_gateways=[{"NatGatewayId": "nat-1", "VpcId": "vpc-a", "State": "available"}],
        vpc_endpoints=[
            {
                "VpcEndpointId": "vpce-1",
                "VpcId": "vpc-a",
                "ServiceName": "com.amazonaws.us-east-1.s3",
            }
        ],
        vpc_peering_connections=[
            {
                "VpcPeeringConnectionId": "pcx-1",
                "RequesterVpcInfo": {"VpcId": "vpc-a", "OwnerId": "111111111111"},
                "AccepterVpcInfo": {"VpcId": "vpc-z", "OwnerId": "222222222222"},
                "Status": {"Code": "active"},
            }
        ],
        route_tables=[
            {
                "RouteTableId": "rtb-d",
                "VpcId": "vpc-d",
                "Associations": [{"Main": True}],
                "Routes": [],
            },
            {
                "RouteTableId": "rtb-main",
                "VpcId": "vpc-a",
                "Associations": [{"Main": True}],
                "Routes": [],
            },
            {
                "RouteTableId": "rtb-pub",
                "VpcId": "vpc-a",
                "Associations": [{"SubnetId": "subnet-pub"}],
                "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"}],
            },
        ],
        internet_gateways=[
            {"InternetGatewayId": "igw-1", "Attachments": [{"VpcId": "vpc-a"}]},
            {"InternetGatewayId": "igw-d", "Attachments": [{"VpcId": "vpc-d"}]},
        ],
    )
    add_region("eu-west-1", [{"VpcId": "vpc-d2", "IsDefault": True}])
    entries.append(e("vpcs", "eu-west-2", None, CollectionStatus.access_denied))
    add_region("ap-south-1", [{"VpcId": "vpc-x", "CidrBlock": "10.2.0.0/16", "IsDefault": False}])
    view = {(x.key, x.region): (x, "snap-1") for x in entries}
    a, b = network_inventory_tables(view, ("us-east-1", "eu-west-1", "eu-west-2"))
    assert [r.cells[0] for r in a.rows] == ["eu-west-2", "us-east-1"]
    row = next(r for r in a.rows if r.cells[0] == "us-east-1")
    for col, val in (
        ("VPCs", "1"),
        ("Public subnets", "1"),
        ("Isolated subnets", "1"),
        ("IGW", "1"),
        ("NAT", "1"),
        ("Route tables", "2"),
        ("Peerings", "1"),
        ("Endpoints", "1"),
        ("TGW attachments", "0"),
    ):
        assert row.cells[a.columns.index(col)] == val
    denied = next(r for r in a.rows if r.cells[0] == "eu-west-2")
    assert denied.status == "access_denied" and denied.cells[a.columns.index("VPCs")] == "unknown"
    assert any("only the default VPC: eu-west-1" in n for n in a.notes)
    assert any("outside the confirmed scope: ap-south-1" in n for n in a.notes)
    assert (
        "Inventory only; segmentation and effective exposure are reviewed in later phases."
        in a.notes
    )
    assert len(b.rows) == 1 and b.rows[0].cells[1] == "vpc-a" and b.rows[0].cells[6] == "yes"
    vpc_row = b.rows[0]
    for col, val in (("NAT", "1"), ("Peerings", "1"), ("Endpoints", "1"), ("TGW", "0")):
        assert vpc_row.cells[b.columns.index(col)] == val
    for table in (a, b):
        for r in table.rows:
            assert r.origins
            assert all(
                (o.key, o.region) in view and view[(o.key, o.region)][1] == o.snapshot
                for o in r.origins
            )
    text = repr(a.rows) + repr(b.rows) + repr(b.notes)
    assert not any(
        word in text for word in ("exposed", "reachable", "segmented", "effective exposure")
    )


def test_network_vpc_table_unknown_subnets_are_not_zero():
    from datetime import UTC, datetime

    from drystone.core.evidence import EvidenceEntry
    from drystone.facts.tables import network_inventory_tables

    now = datetime(2025, 1, 1, tzinfo=UTC)
    keys = (
        "vpcs",
        "subnets",
        "route_tables",
        "internet_gateways",
        "nat_gateways",
        "egress_only_internet_gateways",
        "vpc_peering_connections",
        "transit_gateway_vpc_attachments",
        "vpc_endpoints",
    )
    entries = []
    for key in keys:
        status = CollectionStatus.access_denied if key == "subnets" else CollectionStatus.collected
        data = (
            [{"VpcId": "vpc-a", "CidrBlock": "10.0.0.0/16", "IsDefault": False}]
            if key == "vpcs"
            else None
            if status != CollectionStatus.collected
            else []
        )
        entries.append(
            EvidenceEntry(
                key=f"ec2/{key}",
                region="us-east-1",
                status=status,
                data=data,
                api_calls=("ec2:DescribeVpcs",),
                collected_at=now,
                **(
                    {"error_code": "Denied", "error_message": "denied"}
                    if status != CollectionStatus.collected
                    else {}
                ),
            )
        )
    view = {(e.key, e.region): (e, "snap") for e in entries}
    _, table = network_inventory_tables(view, ("us-east-1",))
    assert table.rows[0].cells[table.columns.index("Public")] == "unknown"


def test_security_service_matrix_keeps_unknown_and_scope():
    from datetime import UTC, datetime

    from drystone.core.evidence import EvidenceEntry
    from drystone.facts.tables import security_service_matrix

    now = datetime(2025, 1, 1, tzinfo=UTC)

    def add(key, region, data, status=CollectionStatus.collected):
        return EvidenceEntry(
            key=key,
            region=region,
            data=data,
            status=status,
            api_calls=("ec2:DescribeVpcs",),
            collected_at=now,
            **(
                {"error_code": "Denied", "error_message": "denied"}
                if status != CollectionStatus.collected
                else {}
            ),
        )

    entries = [
        add("guardduty/detectors", "us-east-1", {"detectors": [{"Status": "ENABLED"}]}),
        add("securityhub/hub", "us-east-1", {"hub": None, "enabled_standards": []}),
        add("guardduty/detectors", "eu-west-1", None, CollectionStatus.access_denied),
        add("guardduty/detectors", "ap-south-1", {"detectors": [{"Status": "ENABLED"}]}),
    ]
    view = {(e.key, e.region): (e, "snap") for e in entries}
    table = security_service_matrix(view, ("us-east-1", "eu-west-1"))
    assert [r.cells[0] for r in table.rows] == ["eu-west-1", "us-east-1"]
    east = next(r for r in table.rows if r.cells[0] == "us-east-1")
    denied = next(r for r in table.rows if r.cells[0] == "eu-west-1")
    assert east.cells[1:3] == ("on", "off")
    assert denied.cells[1] == "unknown" and denied.status == "not_collected"
    assert any("ap-south-1" in note for note in table.notes)
    assert all(
        (o.key, o.region) in view and view[(o.key, o.region)][1] == o.snapshot
        for r in table.rows
        for o in r.origins
    )


def test_coverage_gap_table_lists_only_gaps_with_affected_points():
    from datetime import UTC, datetime

    from drystone.core.evidence import EvidenceEntry
    from drystone.facts.tables import coverage_gap_table

    now = datetime(2025, 1, 1, tzinfo=UTC)

    def make(key, region, status, error=None):
        return EvidenceEntry(
            key=key,
            region=region,
            status=status,
            data=[] if status is CollectionStatus.collected else None,
            api_calls=("ec2:DescribeVpcs",),
            collected_at=now,
            **(
                {"error_code": error, "error_message": "denied"}
                if status is not CollectionStatus.collected
                else {}
            ),
        )

    entries = [
        make("inventory/ec2_instances", "us-east-1", CollectionStatus.collected),
        make("guardduty/detectors", "eu-west-1", CollectionStatus.access_denied, "A" * 60),
        make("iam/account_summary", "global", CollectionStatus.error, "Oops"),
        make("guardduty/detectors", "ap-south-1", CollectionStatus.access_denied, "Denied"),
    ]
    view = {(e.key, e.region): (e, "snap") for e in entries}
    table = coverage_gap_table(view, ("us-east-1", "eu-west-1"))
    assert {(r.cells[0], r.cells[1]) for r in table.rows} == {
        ("guardduty/detectors", "eu-west-1"),
        ("iam/account_summary", "global"),
    }
    eu = next(r for r in table.rows if r.cells[1] == "eu-west-1")
    global_row = next(r for r in table.rows if r.cells[1] == "global")
    assert len(eu.cells[3]) == 48 and "1.6" in eu.cells[4]
    assert "1.1" in global_row.cells[4]
    assert any("ap-south-1" in note for note in table.notes)
    assert all(
        (o.key, o.region) in view and view[(o.key, o.region)][1] == o.snapshot
        for r in table.rows
        for o in r.origins
    )


def test_coverage_gap_table_without_gaps_says_so():
    from datetime import UTC, datetime

    from drystone.core.evidence import EvidenceEntry
    from drystone.facts.tables import coverage_gap_table

    entry = EvidenceEntry(
        key="guardduty/detectors",
        region="us-east-1",
        status=CollectionStatus.collected,
        data={"detectors": []},
        api_calls=("ec2:DescribeVpcs",),
        collected_at=datetime(2025, 1, 1, tzinfo=UTC),
    )
    table = coverage_gap_table({(entry.key, entry.region): (entry, "snap")}, None)
    assert not table.rows and "No coverage gaps in the current view." in table.notes


def test_tables_for_point_dispatches_by_item():
    from drystone.facts.tables import tables_for_point

    view = make_view()
    assert [t.title for t in tables_for_point("1.3", view, SCOPE)] == ["Region status"]
    assert [t.title for t in tables_for_point("1.4", view, SCOPE)] == ["Region by resource type"]
    assert [t.title for t in tables_for_point("1.9", view, SCOPE)] == ["Region by resource type"]
    assert tables_for_point("1.1", view, SCOPE) == ()


def test_tables_for_point_without_inventory_reports_unknown():
    from drystone.facts.tables import tables_for_point

    tables = tables_for_point("1.3", {}, SCOPE)
    assert len(tables) == 1 and not tables[0].rows
    assert tables[0].notes[0].startswith("unknown:")


def test_markdown_and_text_render_same_rows_notes_and_sources():
    from drystone.facts.tables import EvidenceTable, Origin, TableRow, render_markdown, render_text

    table = EvidenceTable(
        "x",
        "Test",
        ("Region", "Name"),
        (
            TableRow(
                ("us-east-1", "a|b"),
                (Origin("snap-1", "inventory/ec2_instances", "us-east-1"),),
                "collected",
            ),
            TableRow(
                ("eu-west-1", "[red]x[/]"),
                (Origin("snap-1", "inventory/ec2_instances", "eu-west-1"),),
                "collected",
            ),
            TableRow(("ap-south-1", "AKIAABCDEFGHIJKLMNOP"), (), "collected"),  # gitleaks:allow
        ),
        ("2 regions collected, none found: x, y",),
    )
    md, text = render_markdown(table), render_text(table)
    assert "| Region | Name |" in md and "a\\|b" in md and "[red]x[/]" in md
    assert "- 2 regions collected, none found: x, y" in md
    assert "Sources: snap-1/inventory/ec2_instances@eu-west-1, us-east-1" in md
    assert "a|b" in text and "[red]x[/]" in text and "· 2 regions collected" in text
    assert "Sources: snap-1/inventory/ec2_instances@eu-west-1, us-east-1" in text
    assert md.count("us-east-1") == text.count("us-east-1") == 2
    assert "AKIAABCDEFGHIJKLMNOP" not in md and "AKIAABCDEFGHIJKLMNOP" not in text  # gitleaks:allow


def test_region_resource_matrix_keeps_global_resource_counts_as_a_note():
    from drystone.facts.tables import region_resource_matrix

    view = make_view()
    for e in (
        resources("inventory/s3_buckets", "global", {"Name": "b1"}, {"Name": "b2"}),
        entry("inventory/route53_hosted_zones", "global", None, CollectionStatus.access_denied),
    ):
        view[(e.key, e.region)] = (e, "snap-1")
    table = region_resource_matrix(view, SCOPE)
    assert "Global: route53_hosted_zones unknown, s3_buckets 2" in table.notes
