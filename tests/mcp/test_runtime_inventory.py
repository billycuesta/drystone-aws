from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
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
from tests.mcp.test_workload_inventory import EC2, LAMBDA, data_rows, pages
from tests.mcp.test_workload_roles import EMPTY, REGION, functions, instance_id, instances

LAYER = f"arn:aws:lambda:{REGION}:123456789012:layer:shared-dependency:3"
AMI = "ami-0123456789abcdef0"


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_2_groups_and_pages_runtime_evidence(tmp_path, language):
    es = language == "es"
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    zip_rows = [
        {
            "FunctionName": f"zip-worker-{i:02d}",
            "Runtime": "python3.12",
            "PackageType": "Zip",
            "Architectures": ["arm64"],
            "Layers": [{"Arn": LAYER}] if i == 0 else [],
        }
        for i in range(32)
    ]
    linked = save_full_snapshot(
        directory,
        project,
        [
            functions(
                REGION,
                *zip_rows,
                {
                    "FunctionName": "node-worker",
                    "Runtime": "nodejs22.x",
                    "PackageType": "Zip",
                    "Architectures": ["x86_64"],
                    "Layers": [{"Arn": LAYER}, {"Arn": LAYER}],
                },
                {
                    "FunctionName": "image-worker",
                    "PackageType": "Image",
                    "Architectures": ["x86_64"],
                },
                {"FunctionName": "legacy-function"},
            ),
            functions(EMPTY, dict(zip_rows[0], Layers=[])),
            instances(
                REGION,
                {
                    "InstanceId": instance_id(1),
                    "ImageId": AMI,
                    "PlatformDetails": "Linux/UNIX",
                    "LaunchTime": "2023-02-01T22:15:00Z",
                },
                {"InstanceId": instance_id(2), "ImageId": AMI, "PlatformDetails": "Linux/UNIX"},
                {
                    "InstanceId": instance_id(3),
                    "ImageId": "ami-other",
                    "PlatformDetails": "Windows",
                },
                {"InstanceId": instance_id(4)},
            ),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(
        directory,
        project,
        [functions(REGION, {"FunctionName": "not-in-linked-inventory"})],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = read_call(server, "phase_start", phase_id=6)

    def read(**kwargs):
        return unalias(read_call(server, "phase_facts", item_id="6.2", **kwargs))

    report = pages(read)
    first, detail = report[0], "\n".join(report[1:])
    assert len(report) >= 3
    runtime, layer, image, function, instance, workloads = (
        (
            "Runtime de Lambda",
            "Capa de Lambda",
            "Imagen de EC2",
            "Función Lambda",
            "Instancia EC2",
            "cargas de trabajo",
        )
        if es
        else (
            "Lambda runtime",
            "Lambda layer",
            "EC2 image",
            "Lambda function",
            "EC2 instance",
            "workloads",
        )
    )
    summary, distinct, filters = (
        ("Resumen", "Versiones distintas por tipo", "Filtros")
        if es
        else ("Summary", "Distinct versions by type", "Filters")
    )
    missing = "no figura en la evidencia guardada" if es else "not shown in saved evidence"
    unchecked = "estado de soporte: no verificado" if es else "support status: not verified"
    opaque = (
        "imagen de contenedor (contenido no visible)"
        if es
        else "container image (contents not visible)"
    )
    assert f"{summary}: 40 {workloads}" in first
    assert f"{function}=36, {instance}=4" in first
    assert f"{distinct}: {runtime}=2, {layer}=1, {image}=2" in first
    assert f"{filters}: region, runtime" in first
    assert data_rows(first, runtime) and "zip-worker-31" not in first
    assert "not-in-linked-inventory" not in detail

    def citation(key, region=REGION):
        return f"[[evidence:{linked}/{key}@{region}]]"

    (python,) = [row for row in data_rows(detail, runtime) if "python3.12" in row]
    assert all(
        value in python
        for value in (
            f"{workloads}: 33",
            unchecked,
            citation(LAMBDA),
            citation(LAMBDA, EMPTY),
            "https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html",
        )
    )
    assert any("nodejs22.x" in row and unchecked in row for row in data_rows(detail, runtime))
    (shared,) = data_rows(detail, layer)
    assert LAYER in shared and f"{workloads}: 2" in shared and citation(LAMBDA) in shared
    (linux,) = [row for row in data_rows(detail, image) if AMI in row]
    assert all(
        value in linux
        for value in (
            "Linux/UNIX",
            f"{workloads}: 2",
            unchecked,
            citation(EC2),
            "página del ciclo de vida del proveedor del sistema operativo"
            if es
            else "operating system vendor's lifecycle page",
        )
    )
    assert any("Windows" in row and "ami-other" in row for row in data_rows(detail, image))

    uses = data_rows(detail, function)
    python_uses = [row for row in uses if "| python3.12 |" in row]
    assert len(python_uses) == 33
    for region, saved in ((REGION, zip_rows), (EMPTY, zip_rows[:1])):
        names = {row["FunctionName"] for row in saved}
        assert {
            row.split(" | ")[3] for row in python_uses if citation(LAMBDA, region) in row
        } == names
    assert all("arm64" in row and "Zip" in row for row in python_uses)
    assert {row.split(" | ")[3] for row in uses if f"| {LAYER} |" in row} == {
        "zip-worker-00",
        "node-worker",
    }
    assert any(
        "image-worker" in row and opaque in row and "Image" in row and "x86_64" in row
        for row in uses
    )
    assert any(
        "legacy-function" in row and missing in row and citation(LAMBDA) in row for row in uses
    )
    machines = data_rows(detail, instance)
    assert len(machines) == 4
    assert all(citation(EC2) in row for row in machines)
    assert any(instance_id(1) in row and "2023-02-01" in row for row in machines)
    assert any(instance_id(4) in row and missing in row for row in machines)

    filtered = pages(read, region=EMPTY, runtime="python3.12")
    assert f"{summary}: 1 {workloads}" in filtered[0]
    (remaining,) = data_rows("\n".join(filtered[1:]), function)
    assert "zip-worker-00" in remaining and citation(LAMBDA, EMPTY) in remaining
    assert all(citation(LAMBDA) not in page and "nodejs22.x" not in page for page in filtered)
    image_filtered = "\n".join(pages(read, runtime=AMI)[1:])
    assert len(data_rows(image_filtered, instance)) == 2 and "ami-other" not in image_filtered
    assert not data_rows("\n".join(pages(read, runtime="python3")), runtime)
    assert not data_rows("\n".join(pages(read, region="eu-west")), function)

    guidance = (
        (
            "pida permiso cada vez",
            "ningún dato del cliente",
            "URL y la fecha de consulta",
            "referencia externa",
            "no verificado",
            "proponga un hallazgo",
            "6.9",
            "no las bibliotecas ni el framework",
        )
        if es
        else (
            "ask permission each time",
            "no client data",
            "URL and date consulted",
            "external reference",
            "not verified",
            "propose a finding",
            "6.9",
            "not the libraries or framework",
        )
    )
    for output in (script, first):
        assert all(value.lower() in output.lower() for value in guidance), output
    assert "later inventory evidence will add" not in script.lower()
    assert "más adelante" not in script.lower().split("6.2 |", 1)[1].split("6.3 |", 1)[0]
    assert ("estado de soporte: compatible" if es else "support status: supported") not in detail


def test_6_2_reads_legacy_full_snapshot_without_inferring_runtime_or_missing_coverage(tmp_path):
    project = make_project(regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    full = save_full_snapshot(
        directory,
        project,
        [
            functions(REGION, {"FunctionName": "legacy-function"}),
            instances(REGION, {"InstanceId": instance_id(1), "ImageId": "ami-partial"}),
            entry(EC2, EMPTY, None, status=CollectionStatus.access_denied),
        ],
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    read_call(server, "phase_start", phase_id=6)
    report = pages(lambda **args: read_call(server, "phase_facts", item_id="6.2", **args))
    detail = "\n".join(report[1:])
    assert "Summary: 2 workloads" in report[0]
    assert "Distinct versions by type: Lambda runtime=0, Lambda layer=0, EC2 image=0" in report[0]
    assert "not shown in saved evidence" in detail and "ami-partial" in detail
    assert f"[[evidence:{full}/{LAMBDA}@{REGION}]]" in detail
    assert f"[[evidence:{full}/{EC2}@{REGION}]]" in detail
    assert "Access denied" in detail and f"[[evidence:{full}/{EC2}@{EMPTY}]]" in detail
    assert "support status: supported" not in detail
