"""Item 6.11 reviews access indicators, not authorization or actual use."""

import json
from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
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
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import EC2, EMPTY, REGION, instance_id, instances

SSM = "ssm/managed_instances"
KEYS = "ec2/key_pairs"


def access_entry(key, region, rows, status="collected"):
    actions = {SSM: "ssm:DescribeInstanceInformation", KEYS: "ec2:DescribeKeyPairs"}
    return entry(key, region, rows, status).model_copy(update={"api_calls": (actions[key],)})


def start(tmp_path, language, inventory, sources, *, regions=(REGION,), legacy=False):
    project = make_project(language=language, regions=regions)
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory, project, inventory, kind="inventory", started_at=NOW - timedelta(days=1)
    )
    if not legacy:
        path = directory / "snapshots" / linked / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["parameters"]["ec2_instance_key_names"] = True
        path.write_text(json.dumps(manifest))
    full = save_full_snapshot(directory, project, sources, inventory_snapshot=linked)
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(call_server_tool(server, "phase_facts", item_id="6.11", **kwargs))

    return directory, linked, full, read, script


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_11_summarizes_and_pages_access_indicators_and_key_age(tmp_path, language):
    es = language == "es"
    rows = [
        {"InstanceId": instance_id(n), "State": {"Name": "running"}, **fields}
        for n, fields in enumerate([{}, {"KeyName": "ops"}, {"KeyName": "ops"}, *[{}] * 37], 1)
    ]
    directory, linked, full, read, script = start(
        tmp_path,
        language,
        [instances(REGION, *rows), instances(EMPTY)],
        [
            access_entry(
                SSM,
                REGION,
                [
                    {"InstanceId": instance_id(1), "PingStatus": "Online"},
                    {"InstanceId": instance_id(3), "PingStatus": "ConnectionLost"},
                ],
            ),
            access_entry(
                KEYS,
                REGION,
                [
                    {"KeyName": "ops", "CreateTime": (NOW - timedelta(days=90)).isoformat()},
                    {"KeyName": "unused", "CreateTime": (NOW - timedelta(days=1)).isoformat()},
                ],
            ),
            access_entry(SSM, EMPTY, []),
            access_entry(KEYS, EMPTY, []),
        ],
        regions=(REGION, EMPTY),
    )
    first, *rest = pages(read)
    detail = "\n".join(rest)
    assert len(rest) >= 3
    assert ("Filtros: region, resources" if es else "Filters: region, resources") in first
    assert "phase_facts" in script.split("6.11 |", 1)[1]
    assert ("no demuestra" if es else "does not prove") in first
    inst = "Instancia" if es else "Instance"
    key_pair = "Par de claves" if es else "Key pair"
    instances_found = data_rows(detail, inst)
    assert len(instances_found) == len(rows)
    assert [row.split(" | ")[3] for row in instances_found[:4]] == (
        ["solo SSM", "solo par de claves", "ambos", "ningún indicador"]
        if es
        else ["SSM only", "key pair only", "both", "neither indicator"]
    )
    assert ("en línea" if es else "online") in instances_found[0]
    assert ("conexión perdida" if es else "connection lost") in instances_found[2]
    assert all(f"[[evidence:{linked}/{EC2}@{REGION}]]" in row for row in instances_found)
    assert all(f"[[evidence:{full}/{SSM}@{REGION}]]" in row for row in instances_found)
    keys = data_rows(detail, key_pair)
    assert len(keys) == 2
    assert ("90 días" if es else "90 days") in keys[0]
    assert ("antiguo" if es else "old") in keys[0]
    assert ("sin referencia en las instancias" if es else "not referenced by instances") in keys[1]
    assert all(f"[[evidence:{linked}/{EC2}@{REGION}]]" in row for row in keys)
    assert all(f"[[evidence:{full}/{KEYS}@{REGION}]]" in row for row in keys)
    selected = "\n".join(pages(read, region=REGION, resources=[instance_id(1), "ops"])[1:])
    assert data_rows(selected, inst) == [instances_found[0]]
    assert data_rows(selected, key_pair) == [keys[0]]  # usage computed before filtering
    assert not data_rows("\n".join(pages(read, resources=["op"])[1:]), key_pair)
    assert not data_rows("\n".join(pages(read, region=EMPTY)[1:]), inst)
    assert not data_rows("\n".join(pages(read, region="eu-west")[1:]), inst)
    assert ("Filtros" if es else "Filters") in read(vpc="vpc-123")
    assert not read_logbook(directory).findings()


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "case", ["absent", "failed", "legacy", "stopped", "incomplete", "legacy_names", "bad_name"]
)
def test_6_11_never_turns_a_gap_into_neither_unused_or_not_applicable(tmp_path, language, case):
    es = language == "es"
    rows = (
        []
        if case == "absent"
        else [
            {
                "InstanceId": instance_id(1),
                "State": {"Name": "stopped" if case == "stopped" else "running"},
                **({"KeyNameMalformed": True} if case == "bad_name" else {}),
            }
        ]
    )
    sources = (
        []
        if case == "legacy"
        else [
            access_entry(SSM, REGION, None, "access_denied")
            if case == "failed"
            else access_entry(
                SSM, REGION, [{"InstanceId": instance_id(1)}] if case == "incomplete" else []
            ),
            access_entry(KEYS, REGION, [{"KeyName": "unknown-age"}]),
        ]
    )
    regions = (REGION, EMPTY) if case == "absent" else (REGION,)
    _, linked, full, read, _ = start(
        tmp_path,
        language,
        [instances(r, *rows) for r in regions],
        sources,
        regions=regions,
        legacy=case in {"legacy", "legacy_names"},
    )
    first, *rest = pages(read)
    body = "\n".join([first, *rest])
    proposal = "Propuesta de no aplicabilidad" if es else "Proposed not applicable"
    assert (proposal in first) is (case == "absent")
    assert proposal not in read(region=REGION)
    if case == "absent":
        assert all(f"[[evidence:{linked}/{EC2}@{r}]]" in first for r in regions)
    else:
        assert ("evidencia incompleta" if es else "evidence is incomplete") in first
        assert ("ningún indicador" if es else "neither indicator") not in body
        assert ("desconocido" if es else "unknown") in body
    if case == "failed":
        assert f"[[evidence:{full}/{SSM}@{REGION}]]" in first
    if case != "legacy":
        assert ("Antigüedad no verificada" if es else "Age not verified") in first
    if case in {"legacy_names", "bad_name"}:
        assert (
            "referencias de instancias desconocidas" if es else "instance references unknown"
        ) in body
        assert (
            "sin referencia en las instancias" if es else "not referenced by instances"
        ) not in body


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_11_partial_instance_inventory_does_not_propose_not_applicable(tmp_path, language):
    es = language == "es"
    _, linked, _, read, _ = start(
        tmp_path,
        language,
        [instances(REGION), entry(EC2, EMPTY, None, status="access_denied")],
        [access_entry(SSM, region, []) for region in (REGION, EMPTY)]
        + [access_entry(KEYS, region, []) for region in (REGION, EMPTY)],
        regions=(REGION, EMPTY),
    )
    first = read()
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    assert (
        "Inventario de instancias no disponible" if es else "Instance inventory unavailable"
    ) in first
    assert f"[[evidence:{linked}/{EC2}@{EMPTY}]]" in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_11_newer_ssm_observation_disagrees_with_empty_inventory(tmp_path, language):
    es = language == "es"
    _, _, full, read, _ = start(
        tmp_path,
        language,
        [instances(REGION)],
        [
            access_entry(SSM, REGION, [{"InstanceId": instance_id(1), "PingStatus": "Online"}]),
            access_entry(KEYS, REGION, [{"KeyName": "unconfirmed", "CreateTime": NOW.isoformat()}]),
        ],
    )
    first, *rest = pages(read)
    assert ("Propuesta de no aplicabilidad" if es else "Proposed not applicable") not in first
    assert f"[[evidence:{full}/{SSM}@{REGION}]]" in first
    assert (
        "referencias de instancias desconocidas" if es else "instance references unknown"
    ) in "\n".join(rest)
