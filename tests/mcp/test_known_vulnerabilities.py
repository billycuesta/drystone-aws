"""Item 6.8 renders open findings by severity and never mistakes gaps for a clean result."""

import re
from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_load_balancer_exposure import V2, load_balancer_fixture
from tests.facts.test_tables import NOW
from tests.mcp.test_reading import (
    call_server_tool,
    entry,
    make_project,
    save_full_snapshot,
    unalias,
)
from tests.mcp.test_workload_roles import REGION, function, functions, instance_id, instances

STATUS = "inspector2/account_status"
COVERAGE = "inspector2/coverage"
FINDINGS = "inspector2/findings"
ENIS = "ec2/network_interfaces"
GROUPS = "ec2/security_group_rules"
ACLS = "ec2/network_acls"
ROUTES = "ec2/route_tables"
IGWS = "ec2/internet_gateways"
SUBNETS = "ec2/subnets"
URLS = "lambda/function_urls"
EC2_TYPE = "AWS_EC2_INSTANCE"
LAMBDA_TYPE = "AWS_LAMBDA_FUNCTION"
ECR_TYPE = "AWS_ECR_CONTAINER_IMAGE"
ALL_TYPES = (EC2_TYPE, LAMBDA_TYPE, ECR_TYPE, "AWS_ECR_REPOSITORY")
EMPTY = "eu-west-2"
RANK = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL", "UNTRIAGED")


def pages(read, **filters):
    first = read(**filters)
    header = re.match(r"(?:Page|Página) 1 (?:of|de) (\d+)\n", first)
    assert header, first
    total = int(header[1])
    result = [first, *(read(page=page, **filters) for page in range(2, total + 1))]
    assert all(len(page) <= 4096 for page in result)
    return result


def data_rows(body, label):
    return [line for line in body.splitlines() if line.startswith(f"{label} | ")]


def active_row(resource_type):
    return {
        "resource_type": resource_type,
        "scan_type": "PACKAGE",
        "scan_status_code": "ACTIVE",
        "scan_status_reason": "SUCCESSFUL",
        "count": 1,
    }


def status_entry(region, enabled):
    return entry(
        STATUS,
        region,
        {
            "accounts": [
                {
                    "accountId": "123456789012",
                    "state": {"status": "ENABLED" if enabled else "DISABLED"},
                }
            ]
        },
    )


def coverage_entry(region, rows):
    return entry(COVERAGE, region, {"rows": rows})


def findings_entry(region, rows, status=CollectionStatus.collected):
    return entry(FINDINGS, region, {"rows": rows}, status)


def row(region, severity, resource_type, resource_id, package=None, vulnerability=None):
    return {
        "region": region,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "severity": severity,
        **({"package": package} if package else {}),
        **({"vulnerability_id": vulnerability} if vulnerability else {}),
    }


def open_findings(region_rows):
    sources = []
    for region, (enabled, coverage_rows, finding_rows) in region_rows.items():
        sources.extend([status_entry(region, enabled), coverage_entry(region, coverage_rows)])
        if finding_rows is not None:
            sources.append(findings_entry(region, finding_rows))
    return sources


FULL = [active_row(resource_type) for resource_type in ALL_TYPES]


def labels(language):
    es = language == "es"
    return {
        "es": es,
        "finding": "Hallazgo abierto" if es else "Open finding",
        "limitation": "Límite" if es else "Limitation",
        "none": "Sin hallazgos abiertos" if es else "No open findings",
        "filters": (
            "Filtros: region, severity, resource_type"
            if es
            else "Filters: region, severity, resource_type"
        ),
        "limit": "exposición a internet" if es else "internet exposure",
        "disabled": "Inspector deshabilitado" if es else "Inspector disabled",
        "partial": "cobertura parcial" if es else "partial coverage",
        "missing": "sin recolectar" if es else "not collected",
        "failed": ("la lectura de hallazgos abiertos falló" if es else "open findings read failed"),
        "title": (
            "Vulnerabilidades críticas o altas abiertas"
            if es
            else "Open critical or high vulnerabilities"
        ),
        "critical": "crítico" if es else "critical",
        "high": "alto" if es else "high",
        "medium": "medio" if es else "medium",
        "low": "bajo" if es else "low",
        "exposed": "expuesto" if es else "exposed",
        "not_shown": "sin exposición mostrada" if es else "no exposure shown",
        "unknown": "desconocido" if es else "unknown",
        "exposed_count": (
            "Hallazgos en recursos expuestos a internet: " if es else "Internet-exposed findings: "
        ),
        "filter_only": (
            "El filtro de exposición solo se admite en el punto 6.8."
            if es
            else "The exposure filter is only supported on item 6.8."
        ),
    }


def severity_word(label, severity):
    return {
        "CRITICAL": label["critical"],
        "HIGH": label["high"],
        "MEDIUM": label["medium"],
        "LOW": label["low"],
    }[severity]


def expected_rows(rows, label, citation):
    return [
        f"{label['finding']} | {item['region']} | {severity_word(label, item['severity'])} "
        f"| {label['unknown']} | {item['resource_type']} | {item['resource_id']} | — "
        f"| [[evidence:{citation}]]"
        for item in rows
    ]


def proposals(directory):
    return [
        state
        for state in read_logbook(directory).findings().values()
        if state.proposal.item_id == "6.8"
    ]


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "mode", ["critical_high", "clean", "disabled", "partial", "failed", "legacy"]
)
def test_6_8_renders_open_findings_with_honest_limits(tmp_path, language, mode):
    label = labels(language)
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [
            instances(REGION, {"InstanceId": instance_id(1), "State": {"Name": "running"}}),
            functions(REGION, function(REGION, "processor")),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    critical = row(
        REGION,
        "CRITICAL",
        LAMBDA_TYPE,
        "processor",
        package="requests",
        vulnerability="CVE-2021-1234",
    )
    findings_rows = [
        critical,
        row(REGION, "HIGH", EC2_TYPE, instance_id(1)),
        row(REGION, "MEDIUM", LAMBDA_TYPE, "reports"),
        row(REGION, "LOW", EC2_TYPE, instance_id(2)),
    ]
    region_rows = {
        REGION: (True, FULL, findings_rows),
        EMPTY: (False, [], []),
    }
    if mode == "clean":
        region_rows = {REGION: (True, FULL, []), EMPTY: (True, FULL, [])}
    elif mode == "disabled":
        region_rows = {REGION: (False, [], []), EMPTY: (False, [], [])}
    elif mode == "partial":
        region_rows = {
            REGION: (True, [active_row(LAMBDA_TYPE)], findings_rows),
            EMPTY: (False, [], []),
        }
    entries = open_findings(region_rows)
    if mode == "failed":
        entries = [
            entry(FINDINGS, REGION, None, CollectionStatus.error)
            if source.key == FINDINGS and source.region == REGION
            else source
            for source in entries
        ]
    elif mode == "legacy":
        entries = [source for source in entries if source.key != FINDINGS]
    full = save_full_snapshot(directory, project, entries, inventory_snapshot=linked)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)
    script_item = script.split("6.8 |", 1)[1].split("6.9 |", 1)[0]
    assert "phase_facts" in script_item
    assert "Later evidence" not in script_item and "Se añadirán" not in script_item
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    report = pages(read)
    body = "\n".join(report)
    assert label["filters"] in report[0]
    assert label["limit"] in report[0]
    findings = proposals(directory)
    detail = data_rows("\n".join(report[1:]), label["finding"])
    if mode == "critical_high":
        counts = ", ".join(
            f"{severity_word(label, name)}={count}"
            for name, count in (
                ("CRITICAL", 1),
                ("HIGH", 1),
                ("MEDIUM", 1),
                ("LOW", 1),
            )
        )
        assert counts in report[0]
        assert len(detail) == 4
        assert detail[0].endswith(f"[[evidence:{full}/{FINDINGS}@{REGION}]]")
        assert [line.split("|")[2].strip() for line in detail] == [
            label["critical"],
            label["high"],
            label["medium"],
            label["low"],
        ]
        assert "requests" in detail[0] and "CVE-2021-1234" in detail[0]
        assert label["disabled"] in body  # the EMPTY region records its limit
        (finding,) = findings
        assert finding.accepted is None and finding.proposal.severity == "high"
        assert finding.proposal.title == label["title"]
        assert instance_id(1) in finding.proposal.description
        assert {citation.key for citation in finding.proposal.citations} == {FINDINGS}
        assert {citation.snapshot for citation in finding.proposal.citations} == {full}
    elif mode == "clean":
        assert label["none"] in report[0]
        assert detail == []
        assert not data_rows(body, label["limitation"])
        assert not findings
    elif mode == "disabled":
        assert label["disabled"] in body
        assert label["none"] not in body
        assert not findings
    elif mode == "partial":
        assert label["partial"] in body
        assert len(detail) == 4
        (finding,) = findings
        assert finding.proposal.severity == "high"
    elif mode == "failed":
        assert label["failed"] in body
        assert label["none"] not in body
        assert detail == []
        assert not findings
    else:
        assert label["missing"] in body
        assert label["none"] not in body
        assert detail == []
        assert not findings


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_8_orders_ranks_pages_and_filters(tmp_path, language):
    label = labels(language)
    es = label["es"]
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    rows = [row(REGION, "CRITICAL", LAMBDA_TYPE, "processor")]
    rows += [
        row(REGION, "HIGH", resource_type, f"resource-{n:03}")
        for n, resource_type in enumerate((EC2_TYPE, LAMBDA_TYPE, EC2_TYPE), start=1)
    ]
    rows += [row(REGION, "MEDIUM", EC2_TYPE, f"resource-{n:03}") for n in range(4, 8)]
    rows += [row(REGION, "LOW", LAMBDA_TYPE, "reports")]
    rows += [row(REGION, "HIGH", EC2_TYPE, f"resource-{n:03}") for n in range(8, 40)]
    expected = sorted(
        rows,
        key=lambda item: (
            RANK.index(item["severity"]),
            item["region"],
            item["resource_type"],
            item["resource_id"],
        ),
    )
    full = save_full_snapshot(directory, project, open_findings({REGION: (True, FULL, rows)}))
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    report = pages(read)
    assert len(report) >= 3, report
    detail = data_rows("\n".join(report[1:]), label["finding"])
    assert detail == expected_rows(expected, label, f"{full}/{FINDINGS}@{REGION}")
    assert detail[0] in report[0]  # the first row leads the summary preview
    assert all(f"[[evidence:{full}/{FINDINGS}@{REGION}]]" in line for line in detail)
    only_critical = "\n".join(pages(read, severity="CRITICAL")[1:])
    assert data_rows(only_critical, label["finding"]) == [detail[0]]
    only_ec2 = "\n".join(pages(read, resource_type=EC2_TYPE)[1:])
    assert data_rows(only_ec2, label["finding"]) == [
        line for line in detail if f" {EC2_TYPE} " in line
    ]
    other_region = "\n".join(pages(read, region=EMPTY)[1:])
    assert data_rows(other_region, label["finding"]) == []
    denied = call_server_tool(server, "phase_facts", detail=True, item_id="6.7", severity="HIGH")
    assert ("El filtro por severidad" if es else "Severity filters") in denied
    rejected = call_server_tool(server, "phase_facts", detail=True, item_id="6.8", vpc="vpc-123")
    assert ("Filtros" if es else "Filters") in rejected
    (finding,) = proposals(directory)
    assert finding.proposal.severity == "high"
    for item in expected:
        if item["severity"] in ("CRITICAL", "HIGH"):
            assert item["resource_id"] in finding.proposal.description


def open_peer_rule(name, group_id, port):
    return {
        "SecurityGroupRuleId": name,
        "GroupId": group_id,
        "IsEgress": False,
        "IpProtocol": "6",
        "FromPort": port,
        "ToPort": port,
        "CidrIpv4": "0.0.0.0/0",
    }


def private_eni(instance):
    """A collected but private interface: complete evidence without any exposure."""
    return {
        "NetworkInterfaceId": f"eni-{instance}",
        "VpcId": "vpc-one",
        "SubnetId": "subnet-a",
        "PrivateIpAddress": "10.0.2.1",
        "Groups": [{"GroupId": "sg-closed"}],
        "InterfaceType": "interface",
        "Attachment": {"InstanceId": instance},
    }


def public_instance_evidence(region, instance, *extra_interfaces):
    """Phase 2 evidence making one instance effectively exposed (public, routed, open port)."""
    interface = {
        "NetworkInterfaceId": f"eni-{instance}",
        "VpcId": "vpc-one",
        "SubnetId": "subnet-a",
        "PrivateIpAddress": "10.0.1.1",
        "Groups": [{"GroupId": "sg-a"}],
        "InterfaceType": "interface",
        "Association": {"PublicIp": "198.51.100.10"},
        "Attachment": {"InstanceId": instance},
    }
    return [
        entry(ENIS, region, [interface, *extra_interfaces]),
        entry(GROUPS, region, [open_peer_rule("sgr-in", "sg-a", 22)]),
        entry(
            ACLS,
            region,
            [
                {
                    "NetworkAclId": "acl-a",
                    "VpcId": "vpc-one",
                    "Associations": [{"SubnetId": "subnet-a"}],
                    "Entries": [
                        {
                            "RuleNumber": 100,
                            "Protocol": "6",
                            "RuleAction": "allow",
                            "Egress": egress,
                            "PortRange": {"From": 0, "To": 65535},
                            "CidrBlock": "0.0.0.0/0",
                        }
                        for egress in (False, True)
                    ],
                }
            ],
        ),
        entry(
            ROUTES,
            region,
            [
                {
                    "RouteTableId": "rtb-main",
                    "VpcId": "vpc-one",
                    "Associations": [{"Main": True}],
                    "Routes": [
                        {
                            "DestinationCidrBlock": "0.0.0.0/0",
                            "GatewayId": "igw-a",
                            "State": "active",
                        }
                    ],
                }
            ],
        ),
        entry(
            IGWS,
            region,
            [
                {
                    "InternetGatewayId": "igw-a",
                    "Attachments": [{"VpcId": "vpc-one", "State": "available"}],
                }
            ],
        ),
        entry(SUBNETS, region, [{"SubnetId": "subnet-a", "VpcId": "vpc-one"}]),
        entry("inventory/ec2_addresses", region, {"count": 0, "resources": []}),
        entry("elbv2/load_balancers", region, []),
        entry("elb/load_balancers", region, []),
    ]


def lambda_url_evidence(region, *functions):
    rows = [
        {
            "FunctionName": name,
            "UrlsStatus": "collected",
            "Urls": [
                {
                    "FunctionArn": f"arn:aws:lambda:{region}:123456789012:function:{name}",
                    "FunctionUrl": f"https://{name}.lambda-url.{region}.on.aws",
                    "AuthType": auth,
                }
            ],
        }
        for name, auth in functions
    ]
    return [entry(URLS, region, rows)]


def lambda_arn(region, name):
    return f"arn:aws:lambda:{region}:123456789012:function:{name}"


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_8_derives_internet_exposure_and_ranks_exposed_first(tmp_path, language):
    label = labels(language)
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    exposed_instance = instance_id(1)
    missing_evidence_instance = instance_id(2)
    private_instance = instance_id(3)
    ecr_image = "arn:aws:ecr:eu-west-1:123456789012:repository/app"
    findings_rows = [
        row(REGION, "CRITICAL", EC2_TYPE, exposed_instance),
        row(REGION, "HIGH", LAMBDA_TYPE, lambda_arn(REGION, "processor")),
        row(EMPTY, "CRITICAL", EC2_TYPE, missing_evidence_instance),
        row(REGION, "CRITICAL", EC2_TYPE, private_instance),
        row(REGION, "MEDIUM", ECR_TYPE, ecr_image),
        row(REGION, "LOW", LAMBDA_TYPE, "reports"),
    ]
    entries = [
        *open_findings(
            {
                region: (True, FULL, [r for r in findings_rows if r["region"] == region])
                for region in (REGION, EMPTY)
            }
        ),
        *public_instance_evidence(REGION, exposed_instance, private_eni(private_instance)),
        *lambda_url_evidence(REGION, ("processor", "NONE"), ("reports", "AWS_IAM")),
    ]
    full = save_full_snapshot(directory, project, entries)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    report = pages(read)
    detail = data_rows("\n".join(report[1:]), label["finding"])
    columns = [
        (line.split("|")[2].strip(), line.split("|")[3].strip(), line.split("|")[5].strip())
        for line in detail
    ]
    assert columns == [
        # Exposed leads even below a non-exposed critical (spec stories 39 and 40).
        (label["critical"], label["exposed"], exposed_instance),
        (label["high"], label["exposed"], lambda_arn(REGION, "processor")),
        (label["critical"], label["not_shown"], private_instance),
        (label["critical"], label["unknown"], missing_evidence_instance),
        (label["medium"], label["unknown"], ecr_image),
        (label["low"], label["not_shown"], "reports"),
    ]
    # Every row cites its finding; exposed and not-shown rows also cite the phase 2 evidence.
    assert f"[[evidence:{full}/{FINDINGS}@{REGION}]]" in detail[0]
    assert f"[[evidence:{full}/{ENIS}@{REGION}]]" in detail[0]
    assert f"[[evidence:{full}/{URLS}@{REGION}]]" in detail[1]
    assert f"[[evidence:{full}/{ENIS}@{REGION}]]" in detail[2]
    assert f"[[evidence:{full}/{URLS}@{REGION}]]" in detail[5]
    assert detail[3].count("[[evidence:") == 1  # no phase 2 source exists for that region
    assert f"{label['exposed_count']}2." in report[0]
    exact = data_rows("\n".join(pages(read, exposure="exposed")[1:]), label["finding"])
    assert exact == [detail[0], detail[1]]
    hidden = data_rows("\n".join(pages(read, exposure="not_shown")[1:]), label["finding"])
    assert hidden == [detail[2], detail[5]]
    unknown = data_rows("\n".join(pages(read, exposure="unknown")[1:]), label["finding"])
    assert unknown == [detail[3], detail[4]]
    denied = call_server_tool(server, "phase_facts", detail=True, item_id="6.7", exposure="exposed")
    assert label["filter_only"] in denied
    (finding,) = proposals(directory)
    lines = finding.proposal.description.splitlines()
    assert exposed_instance in lines[0]  # the exposed critical leads the finding
    assert lambda_arn(REGION, "processor") in lines[1]  # before unexposed criticals
    assert label["exposed"] in finding.proposal.description
    assert {citation.key for citation in finding.proposal.citations} >= {FINDINGS, ENIS, URLS}


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_8_exposure_is_unknown_when_phase_two_evidence_unusable(tmp_path, language):
    label = labels(language)
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    failed_region_instance = instance_id(1)
    legacy_region_instance = instance_id(2)
    sources = open_findings(
        {
            REGION: (True, FULL, [row(REGION, "HIGH", EC2_TYPE, failed_region_instance)]),
            EMPTY: (True, FULL, [row(EMPTY, "CRITICAL", EC2_TYPE, legacy_region_instance)]),
        }
    )
    entries = [
        *sources,
        entry(ENIS, REGION, None, CollectionStatus.error),  # failed phase 2 read
        # EMPTY has no phase 2 evidence at all (legacy-style).
    ]
    full = save_full_snapshot(directory, project, entries)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    detail = data_rows("\n".join(pages(read)[1:]), label["finding"])
    assert len(detail) == 2
    for line in detail:
        assert label["unknown"] in line  # never "not exposed" without usable evidence
        assert f"[[evidence:{full}/{FINDINGS}@" in line
    assert f"[[evidence:{full}/{ENIS}@{REGION}]]" in detail[1]  # cite the failed read
    assert detail[0].count("[[evidence:") == 1  # no legacy phase 2 evidence to cite
    unknown = data_rows("\n".join(pages(read, exposure="unknown")[1:]), label["finding"])
    assert unknown == detail
    hidden = data_rows("\n".join(pages(read, exposure="not_shown")[1:]), label["finding"])
    assert hidden == []


def test_6_8_cannot_rule_out_exposure_from_sparse_enis_or_incomplete_function_urls(tmp_path):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    instance = instance_id(1)
    rows = [row(REGION, "HIGH", EC2_TYPE, instance)] + [
        row(REGION, "HIGH", LAMBDA_TYPE, name) for name in ("partial", "legacy", "missing")
    ]
    full = save_full_snapshot(
        directory,
        project,
        [
            *open_findings({REGION: (True, FULL, rows)}),
            entry(ENIS, REGION, [private_eni(instance)]),
            entry(
                URLS,
                REGION,
                [
                    {"FunctionName": "partial", "UrlsStatus": "partial", "Urls": []},
                    {"FunctionName": "legacy", "UrlsStatus": "collected", "Urls": [{}]},
                ],
            ),
        ],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    detail = data_rows("\n".join(pages(read)[1:]), "Open finding")
    assert len(detail) == 4
    assert all(" | unknown | " in line for line in detail)
    assert f"[[evidence:{full}/{ENIS}@{REGION}]]" in detail[0]
    assert all(f"[[evidence:{full}/{URLS}@{REGION}]]" in line for line in detail[1:])
    assert not data_rows("\n".join(pages(read, exposure="EXPOSED")[1:]), "Open finding")


@pytest.mark.parametrize("mode", ["effective", "partial_targets", "failed_enis"])
def test_6_8_uses_saved_load_balancer_backend_path(tmp_path, mode):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    topology = load_balancer_fixture()
    instance = topology[ENIS][1]["Attachment"]["InstanceId"]
    if mode == "partial_targets":
        topology[V2][0]["TargetGroups"][0]["TargetsStatus"] = "partial"
    full = save_full_snapshot(
        directory,
        project,
        [
            *open_findings({REGION: (True, FULL, [row(REGION, "HIGH", EC2_TYPE, instance)])}),
            *(
                entry(key, REGION, None, CollectionStatus.error)
                if key == ENIS and mode == "failed_enis"
                else entry(key, REGION, data)
                for key, data in topology.items()
            ),
        ],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    (finding,) = data_rows("\n".join(pages(read)[1:]), "Open finding")
    expected = "exposed" if mode == "effective" else "unknown"
    assert f" | {expected} | " in finding
    assert f"[[evidence:{full}/{V2}@{REGION}]]" in finding
    assert f"[[evidence:{full}/{ENIS}@{REGION}]]" in finding


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("mode", ["disabled", "mixed", "clean"])
def test_6_8_summary_previews_cited_limits_before_counts(tmp_path, language, mode):
    label = labels(language)
    es = label["es"]
    third = "eu-west-3"
    regions = (REGION, EMPTY, third)
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=tmp_path)
    region_rows = dict.fromkeys(regions, (False, [], []))
    if mode == "mixed":
        region_rows[REGION] = (
            True,
            [active_row(LAMBDA_TYPE)],
            [row(REGION, "HIGH", LAMBDA_TYPE, "processor")],
        )
        region_rows[third] = (True, FULL, [])
    elif mode == "clean":
        region_rows = dict.fromkeys(regions, (True, FULL, []))
    full = save_full_snapshot(directory, project, open_findings(region_rows))
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.8", **kwargs)
        )

    report = pages(read)
    summary = report[0]
    limits = "Límites:" if es else "Limits:"
    counts = "Hallazgos abiertos por severidad:" if es else "Open findings by severity:"
    exposed_count = f"{label['exposed_count']}0."
    assert label["filters"] in summary and "resource_type, exposure" in summary
    assert counts in summary and exposed_count in summary
    if mode == "clean":
        assert limits not in summary
        assert label["none"] in summary
        assert len(report) == 1
        return

    assert summary.index(limits) < summary.index(counts) < summary.index(exposed_count)
    warning = (
        "los ceros no indican un resultado limpio" if es else "zeros below are not a clean result"
    )
    assert warning in summary[: summary.index(counts)]
    assert label["none"] not in summary
    assert f"{label['critical']}=0" in summary
    limited_regions = regions if mode == "disabled" else regions[:2]
    assert f"{limits} {len(limited_regions)} " in summary
    by_kind = "Por tipo:" if es else "By kind:"
    breakdown = next(line for line in summary.splitlines() if line.startswith(by_kind))
    assert label["disabled"] in breakdown
    if mode == "mixed":
        assert label["partial"] in breakdown
        assert f"{label['high']}=1" in summary
    detail = "\n".join(report[1:])
    limit_rows = data_rows(detail, label["limitation"])
    assert [line.split(" | ")[1] for line in limit_rows] == list(limited_regions)
    assert data_rows(summary, label["limitation"]) == limit_rows[:2]
    for region, line in zip(limited_regions, limit_rows, strict=True):
        for key in (FINDINGS, COVERAGE, STATUS):
            assert f"[[evidence:{full}/{key}@{region}]]" in line

    if mode == "mixed":
        (finding,) = data_rows(detail, label["finding"])
        assert "processor" in finding
        filtered_summary, *filtered_detail = pages(
            read, severity="CRITICAL", resource_type=LAMBDA_TYPE, exposure="exposed"
        )
        assert f"{label['high']}=1" in filtered_summary  # counts remain unfiltered
        assert data_rows(filtered_summary, label["limitation"]) == limit_rows
        assert data_rows("\n".join(filtered_detail), label["finding"]) == []
        assert limits not in pages(read, region=third)[0]

    regional_summary, *_ = pages(read, region=EMPTY)
    assert f"{limits} 1 " in regional_summary
    assert data_rows(regional_summary, label["limitation"]) == [limit_rows[1]]
