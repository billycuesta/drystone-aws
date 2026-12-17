"""Typed sensitivity through sourced answers on saved projects, never inferred from prose."""

import json

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.scribe.extract import extract_pending
from tests.mcp.test_data_store_inventory import (
    EAST,
    ITEM,
    LOCATIONS,
    WEST,
    buckets,
    inventory,
    regions,
    review,
    saved,
)
from tests.mcp.test_reading import unalias
from tests.mcp.test_scribe_extract import _archive, _backend
from tests.mcp.test_workload_inventory import data_rows, pages

IDENTIFIER = "example-customer-data"
HINT = "example-pii-archive"


def record(directory, turn, text, annotation):
    _archive(directory, turn=turn, text=text)
    extract_pending(directory, _backend(annotation))


def question(directory, index, language, identity):
    prefix = "Preguntar al cliente por" if language == "es" else "Ask the client about"
    text = f"{prefix} {identity['type']} {identity['region']} {identity['identifier']}"
    record(
        directory,
        f"question-{index}",
        text,
        {
            "kind": "client_question",
            "phase_id": "phase-7",
            "item_id": ITEM,
            "question": text,
            "reason": "7.1",
        },
    )
    return read_logbook(directory).by_type("client_request")[-1].entry.id


def reply(directory, index, request, answer, source, **typed):
    record(
        directory,
        f"answer-{index}",
        f"{answer} {source}",
        {
            "kind": "client_answer",
            "question_id": request,
            "answer": answer,
            "source": source,
            **typed,
        },
    )


def identity(kind, region, identifier=IDENTIFIER):
    return {"type": kind, "region": region, "identifier": identifier}


def retract(directory, note, language):
    reason = "Retirar esta declaración" if language == "es" else "Retract this declaration"
    record(
        directory,
        f"retract-{note.seq}",
        reason,
        {"kind": "amendment", "target_id": note.id, "reason": reason, "retracted": True},
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_1_reports_only_current_typed_answers_by_exact_store(tmp_path, language):
    es = language == "es"
    location = saved(
        LOCATIONS,
        "global",
        [{"Name": IDENTIFIER, "Region": WEST, "RegionStatus": "collected"}],
        "s3:ListAllMyBuckets",
    )
    directory, inv, tool, read = review(
        tmp_path,
        language,
        [
            regions(EAST, WEST),
            buckets(IDENTIFIER, HINT),
            *[
                saved(
                    "inventory/rds_instances",
                    region,
                    inventory([{"DBInstanceIdentifier": IDENTIFIER}]),
                    "rds:DescribeDBInstances",
                )
                for region in (EAST, WEST)
            ],
            saved(
                "inventory/rds_clusters",
                EAST,
                inventory([{"DBClusterIdentifier": IDENTIFIER}]),
                "rds:DescribeDBClusters",
            ),
        ],
        full=[location],
    )
    script = tool("phase_start", phase_id=7)
    source = "Responsable de datos" if es else "Data owner"
    words = (
        {"yes": "sí", "no": "no", "unresolved": "sin resolver"}
        if es
        else {state: state for state in ("yes", "no", "unresolved")}
    )
    east = identity("rds_instance", EAST)
    cluster = identity("rds_cluster", EAST)
    # The answer to the earliest question comes after the answer to the later question.
    correction = question(directory, "correction", language, east)
    cases = (
        (east, "yes"),
        (identity("rds_instance", WEST), "yes"),
        (cluster, "yes"),
        (cluster, "unresolved"),
        (identity("s3_bucket", WEST), "yes"),
        (
            identity("s3_bucket", WEST, HINT),
            "yes",
        ),  # Not an exact region match for the unknown bucket.
    )
    for i, (store, sensitive) in enumerate(cases):
        request = question(directory, i, language, store)
        reply(
            directory,
            i,
            request,
            words[sensitive],
            source,
            sensitivity={"store": store, "sensitive": sensitive},
        )
    reply(
        directory,
        "correction",
        correction,
        words["no"],
        source,
        sensitivity={"store": east, "sensitive": "no"},
    )
    latest = question(directory, "latest", language, east)
    reply(
        directory,
        "latest",
        latest,
        words["yes"],
        source,
        sensitivity={"store": east, "sensitive": "yes"},
    )
    retract(directory, read_logbook(directory).by_type("note")[-1].entry, language)

    legacy = question(directory, "legacy", language, identity("s3_bucket", "unknown", HINT))
    legacy_answer = f"{HINT}: {words['yes']}"
    reply(directory, "legacy", legacy, legacy_answer, source)
    # Emulate an old logbook record written before the optional field existed.
    path = directory / "logbook.jsonl"
    records = [json.loads(line) for line in path.read_text().splitlines()]
    records[-1].pop("sensitivity", None)
    path.write_text("".join(json.dumps(record) + "\n" for record in records))

    first, *details = pages(read)
    label = "Almacén" if es else "Store"
    states = (
        "sí=2; no=1; sin resolver=1; sin declaración=1"
        if es
        else ("yes=2; no=1; unresolved=1; none=1")
    )
    assert states in first
    assert ("texto libre no cuentan" if es else "prose answers do not count") in first
    assert ("respuesta estructurada" if es else "structured answer") in script
    assert ("sin resolver" if es else "unresolved") in script
    assert data_rows(first, label)
    rows = data_rows(unalias("\n".join(details)), label)
    assert len(rows) == 5
    assert all(f"[[evidence:{inv}/inventory/" in row for row in rows)
    declared = "Sensibilidad declarada" if es else "Declared sensitivity"
    for kind, region, resource, state in (
        ("s3_bucket", WEST, IDENTIFIER, "yes"),
        ("s3_bucket", "unknown", HINT, "none"),
        ("rds_instance", EAST, IDENTIFIER, "no"),
        ("rds_instance", WEST, IDENTIFIER, "yes"),
        ("rds_cluster", EAST, IDENTIFIER, "unresolved"),
    ):
        (row,) = [row for row in rows if row.split(" | ")[1:4] == [kind, region, resource]]
        status = words.get(state, "sin declaración" if es else "none")
        assert f"{declared}: {status}" in row
        assert ("#" in row) is (state != "none")
    filtered, *filtered_details = pages(
        read, region=EAST, resource_type="rds_instance", resources=[IDENTIFIER]
    )
    assert (
        "sí=0; no=1; sin resolver=0; sin declaración=0"
        if es
        else "yes=0; no=1; unresolved=0; none=0"
    ) in filtered
    assert len(data_rows("\n".join(filtered_details), label)) == 1
    assert (
        "sí=0; no=0; sin resolver=0; sin declaración=0"
        if es
        else "yes=0; no=0; unresolved=0; none=0"
    ) in read(resources=["example-customer"])

    view = read_logbook(directory)
    assert not view.problems
    declarations = view.sensitivity_declarations()
    assert len(declarations) == 5  # Includes the explicit declaration for the unmatched region.
    by_store = {
        (key.type, key.region, key.identifier): value for key, value in declarations.items()
    }
    negative = by_store["rds_instance", EAST, IDENTIFIER]
    assert (negative.sensitive, negative.is_sensitive, negative.source) == ("no", False, source)
    assert not by_store["rds_cluster", EAST, IDENTIFIER].is_sensitive
    assert by_store["rds_instance", WEST, IDENTIFIER].is_sensitive
    assert ("bitácora" if es else "logbook") + f" #{negative.note_seq}" in filtered
    history = tool("logbook_read", seq=negative.note_seq)
    assert f"{declared}: {words['no']}" in history
    assert IDENTIFIER in history and EAST in history and source in history
    legacy_history = tool("logbook_read", seq=records[-1]["seq"])
    assert legacy_answer in legacy_history and source in legacy_history
    assert declared not in legacy_history
    assert not view.findings()

    with path.open("a") as stream:
        stream.write("{\n")  # A damaged line must not make logbook coverage look complete.
    assert ("podrían estar incompletas" if es else "declarations may be incomplete") in read()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("invalid", ["status", "type", "region", "identifier", "source", "extra"])
def test_invalid_typed_answers_do_not_close_the_client_question(tmp_path, language, invalid):
    directory, _, tool, read = review(tmp_path, language, (), mode="missing")
    tool("phase_start", phase_id=7)
    store = identity("rds_instance", EAST)
    request = question(directory, 1, language, store)
    sensitivity = {"store": store, "sensitive": "yes"}
    source = "Data owner" if language == "en" else "Responsable de datos"
    match invalid:
        case "status":
            sensitivity["sensitive"] = True
        case "type":
            store["type"] = "rds"
        case "region":
            store["region"] = "unknown"
        case "identifier":
            store["identifier"] = " "
        case "source":
            source = " "
        case "extra":
            store["description"] = "unrelated"
    reply(
        directory, 1, request, "yes" if language == "en" else "sí", source, sensitivity=sensitivity
    )
    view = read_logbook(directory)
    assert view.client_questions()[request].is_open
    assert not view.by_type("note")
    assert not view.sensitivity_declarations()
    assert ("Not collected" if language == "en" else "No recopilada") in read()
