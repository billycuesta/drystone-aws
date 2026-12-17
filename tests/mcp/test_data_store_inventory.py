"""Read the 7.1 inventory, its coverage and the client declaration workflow."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from drystone.mcp.server import build_server
from drystone.phases.loader import get_item_title, get_phase
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    entry,
    make_project,
    save_full_snapshot,
    unalias,
)
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_workload_inventory import data_rows, pages

EAST, WEST = "us-east-1", "eu-west-1"
ITEM = "7.1"
BUCKETS = "inventory/s3_buckets"
LOCATIONS = "s3/bucket_public_access"
REGIONS = "inventory/regions"
TYPES = (
    (
        "rds_instance",
        "rds_instances",
        "DBInstanceIdentifier",
        "rds:DescribeDBInstances",
        "example-pii-db",
    ),
    ("rds_cluster", "rds_clusters", "DBClusterIdentifier", "rds:DescribeDBClusters", "example-db"),
    ("dynamodb_table", "dynamodb_tables", "TableName", "dynamodb:ListTables", "example-table"),
    (
        "sqs_queue",
        "sqs_queues",
        "QueueUrl",
        "sqs:ListQueues",
        f"https://sqs.{EAST}.amazonaws.com/000000000000/example-pci.fifo",
    ),
    (
        "sns_topic",
        "sns_topics",
        "TopicArn",
        "sns:ListTopics",
        f"arn:aws:sns:{EAST}:000000000000:example-topic",
    ),
    (
        "efs_file_system",
        "efs_file_systems",
        "FileSystemId",
        "elasticfilesystem:DescribeFileSystems",
        "fs-0123456789abcdef0",
    ),
    ("ebs_volume", "ec2_volumes", "VolumeId", "ec2:DescribeVolumes", "vol-0123456789abcdef0"),
)


def saved(key, region, data, action, status="collected"):
    return entry(key, region, data, status).model_copy(update={"api_calls": (action,)})


def buckets(*names):
    return saved(
        BUCKETS, "global", inventory([{"Name": name} for name in names]), "s3:ListAllMyBuckets"
    )


def inventory(rows):
    return {"count": len(rows), "resources": rows}


def regions(*names):
    rows = [{"RegionName": r, "OptInStatus": "opt-in-not-required"} for r in names]
    return saved(REGIONS, "global", rows, "ec2:DescribeRegions")


def regional(region, *, populated=False):
    return [
        saved(
            f"inventory/{key}",
            region,
            inventory([{field: sample.replace(EAST, region)}] if populated else []),
            action,
        )
        for _, key, field, action, sample in TYPES
    ]


def review(tmp_path, language, entries, *, mode="linked", full=()):
    project = make_project(language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    if mode == "legacy":
        inv = save_full_snapshot(directory, project, entries)
    elif mode == "missing":
        inv = None
    else:
        inv = save_full_snapshot(
            directory, project, entries, kind="inventory", started_at=NOW - timedelta(days=1)
        )
        if mode == "linked":
            save_full_snapshot(directory, project, full, inventory_snapshot=inv)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)

    def tool(name, **kwargs):
        return unalias(call_server_tool(server, name, **kwargs))

    def read(**kwargs):
        return tool("phase_facts", item_id=ITEM, detail=True, **kwargs)

    return directory, inv, tool, read


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_1_phase_script_localizes_all_thirteen_items(tmp_path, language):
    directory, _, tool, read = review(tmp_path, language, (), mode="missing")
    save_full_snapshot(directory, make_project(language=language, regions=(EAST,)), ())
    es = language == "es"
    script = tool("phase_start", phase_id=7)
    assert ("phase-7: Datos y secretos" if es else "phase-7: Data and secrets") in script
    assert "Required progress: 0/11" in script
    assert "phase_facts" in script and "7.1" in script
    assert ("respuesta del cliente" if es else "client answer") in script
    for number, item in enumerate(get_phase("phase-7").items, 1):
        ident = f"7.{number}"
        requirement = "required" if number <= 11 else "optional"
        assert f"{ident} | {get_item_title(ident, language)} | {requirement} |" in script
        if es:
            assert all(
                value not in script
                for value in (item.title, item.question, item.why_it_matters, item.background)
            )
    for label in (
        ("Pregunta", "Por qué importa", "Contexto")
        if es
        else ("Question", "Why it matters", "Background")
    ):
        assert sum(line.startswith(f"{label}: ") for line in script.splitlines()) == 13
    first = read()
    assert ("No recopilada" if es else "Not collected") in first
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_1_summarizes_and_pages_every_cited_store_with_exact_filters(tmp_path, language):
    es = language == "es"
    bucket_names = [
        "example-pii-bucket",
        "example-unknown-bucket",
        *[f"example-bucket-{i:02}" for i in range(40)],
    ]
    location = saved(
        LOCATIONS,
        "global",
        [
            {"Name": name, "Region": WEST, "RegionStatus": "collected"}
            for name in bucket_names
            if name != "example-unknown-bucket"
        ],
        "s3:ListAllMyBuckets",
    )
    directory, inv, _, read = review(
        tmp_path,
        language,
        [
            regions(EAST, WEST),
            buckets(*bucket_names),
            *regional(EAST, populated=True),
            *regional(WEST, populated=True),
        ],
        full=[location],
    )
    first, *rest = pages(read)
    assert len(rest) > 2
    assert ("Resumen: 56" if es else "Summary: 56") in first
    assert all(
        f"{key}=" in first
        for key in ("s3_bucket", *(kind for kind, *_ in TYPES), EAST, WEST, "unknown")
    )
    for label in (
        ("Filtros", "etiquetas de clasificación", "región del bucket")
        if es
        else ("Filters", "classification tags", "bucket region")
    ):
        assert label in first
    for name in (
        "Redshift",
        "OpenSearch",
        "ElastiCache",
        "Kinesis",
        "MSK",
        "DocumentDB",
        "Neptune",
    ):
        assert name in first
    assert all(item in first for item in ("7.3", "7.6", "2.6", "2.9"))
    label = "Almacén" if es else "Store"
    assert data_rows(first, label)
    rows = data_rows("\n".join(rest), label)
    assert len(rows) == 56
    assert all(f"[[evidence:{inv}/inventory/" in row for row in rows)
    known = next(row for row in rows if "example-pii-bucket" in row)
    unknown = next(row for row in rows if "example-unknown-bucket" in row)
    assert f"/{LOCATIONS}@global]]" in known and WEST in known
    assert f"/{BUCKETS}@global]]" in unknown and "unknown" in unknown
    assert ("Indicio por nombre: pii" if es else "Name hint: pii") in known
    for kind, key, _, _, sample in TYPES:
        for region in (EAST, WEST):
            (matched,) = [row for row in rows if row.split(" | ")[1:3] == [kind, region]]
            expected = sample.replace(EAST, region).replace(
                "000000000000",
                "external-account-a"
                if sample.startswith("arn:")
                else ("cuenta externa A" if es else "external account A"),
            )
            assert expected in matched
            assert f"/inventory/{key}@{region}]]" in matched
    assert data_rows(
        "\n".join(
            pages(read, region=WEST, resource_type="s3_bucket", resources=["example-pii-bucket"])[
                1:
            ]
        ),
        label,
    ) == [known]
    assert data_rows(
        "\n".join(pages(read, region="unknown", resource_type="s3_bucket")[1:]), label
    ) == [unknown]
    for filters in (
        {"region": "eu-west"},
        {"resource_type": "s3"},
        {"resources": ["example-pii"]},
        {"resource_type": "S3_BUCKET"},
    ):
        filtered, *details = pages(read, **filters)
        assert not data_rows("\n".join(details), label)
        assert ("región del bucket" if es else "bucket region") in filtered
    assert ("Filtros:" if es else "Filters:") in read(vpc="vpc-example")
    assert not read_logbook(directory).findings()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_1_a_bucket_seen_only_in_location_evidence_prevents_an_absence_proposal(
    tmp_path, language
):
    es = language == "es"
    location = saved(
        LOCATIONS,
        "global",
        [{"Name": "example-new-bucket", "RegionStatus": "access_denied"}],
        "s3:ListAllMyBuckets",
    )
    _, _, _, read = review(
        tmp_path, language, [regions(EAST), buckets(), *regional(EAST)], full=[location]
    )
    first, *details = pages(read)
    assert ("instantáneas no coinciden" if es else "captures disagree") in first
    assert f"/{LOCATIONS}@global]]" in first
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    assert not data_rows("\n".join(details), "Almacén" if es else "Store")


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "case", ["complete", "failed", "malformed", "missing", "legacy", "scope", "pre-full"]
)
def test_7_1_proposes_not_applicable_only_for_verified_account_wide_absence(
    tmp_path, language, case
):
    es = language == "es"
    source = [regions(EAST, WEST), buckets(), *regional(EAST), *regional(WEST)]
    mode = "linked"
    if case == "failed":
        source[-1] = saved(
            "inventory/ec2_volumes", WEST, None, "ec2:DescribeVolumes", "access_denied"
        )
    elif case == "malformed":
        source[-1] = saved(
            "inventory/ec2_volumes",
            WEST,
            {"count": 0, "resources": [{"VolumeId": False}]},
            "ec2:DescribeVolumes",
        )
    elif case == "missing":
        source.pop()
    elif case == "legacy":
        source.pop(0)  # Embedded inventory without a saved enabled-region listing.
        mode = "legacy"
    elif case == "scope":
        source = [regions(EAST, WEST), buckets(), *regional(EAST)]
    elif case == "pre-full":
        mode = "inventory"
    _, inv, _, read = review(tmp_path, language, source, mode=mode)
    first, *details = pages(read)
    proposal = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (proposal in first) is (case in {"complete", "pre-full"})
    assert proposal not in read(region=EAST)
    if case in {"scope", "legacy"}:
        assert ("cobertura regional" if es else "regional coverage") in first.lower()
    if case in {"failed", "malformed", "missing", "scope"}:
        assert "ebs_volume" in first
    if case in {"failed", "malformed", "complete", "pre-full"}:
        assert f"[[evidence:{inv}/inventory/ec2_volumes@{WEST}]]" in "\n".join(details)


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_1_sensitivity_answer_is_a_sourced_logbook_declaration(tmp_path, language):
    es = language == "es"
    directory, _, tool, read = review(
        tmp_path, language, [regions(EAST), buckets("example-pii-bucket"), *regional(EAST)]
    )
    tool("phase_start", phase_id=7)
    assert ("respuesta del cliente" if es else "client answer") in read()
    question = (
        "¿El bucket example-pii-bucket contiene datos sensibles?"
        if es
        else "Does the example-pii-bucket bucket hold sensitive data?"
    )
    _archive(directory, text=f"{'Preguntar al cliente' if es else 'Ask the client'}: {question}")
    extract_pending(
        directory,
        _backend(
            {
                "kind": "client_question",
                "phase_id": "phase-7",
                "item_id": ITEM,
                "question": question,
                "reason": "7.1",
            }
        ),
    )
    (request,) = [row.entry for row in read_logbook(directory).by_type("client_request")]
    answer = (
        "example-pii-bucket contiene datos sensibles."
        if es
        else "example-pii-bucket contains sensitive data."
    )
    source = "Responsable de datos, reunión inicial." if es else "Data owner, opening meeting."
    _archive(directory, turn="turn-sensitivity-answer", text=f"{answer} {source}")
    extract_pending(
        directory,
        _backend(
            {"kind": "client_answer", "question_id": request.id, "answer": answer, "source": source}
        ),
    )
    (note,) = [row.entry for row in read_logbook(directory).by_type("note")]
    assert (
        note.text,
        note.basis,
        note.client_request_id,
        note.client_answer_source,
        note.citations,
    ) == (answer, "auditor_declaration", request.id, source, ())
    history = tool("logbook_read", phase_id="phase-7", item_id=ITEM)
    assert answer in history and source in history
    assert answer not in read()  # A declaration is not collected evidence.
    assert not read_logbook(directory).findings()
