from datetime import timedelta

import pytest

from drystone.core.evidence import CollectionStatus
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    clean_read,
    entry,
    make_project,
    save_full_snapshot,
)
from tests.mcp.test_workload_inventory import data_rows, pages
from tests.mcp.test_workload_roles import EC2, EMPTY, REGION, instance, instances

IMAGES = "ec2/instance_images"
REPOS = "ecr/repositories"
PATCH = "ssm/instance_patch_states"


def repo(name, mode, scan):
    return {"RepositoryName": name, "ImageTagMutability": mode, "ScanOnPush": scan}


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_6_pages_provenance_repository_controls_and_only_reported_patches(tmp_path, language):
    es = language == "es"
    project = make_project(language=language, regions=(REGION, EMPTY))
    directory = create_project(project, base=tmp_path)
    old, recent, hidden = (f"ami-{i:017x}" for i in range(3))
    images = [
        {
            "ImageId": old,
            "Visible": True,
            "OwnerId": "123456789012",
            "ImageOwnerAlias": "amazon",
            "CreationDate": (NOW - timedelta(days=601, hours=4)).isoformat(),
            "Public": True,
            "Marketplace": False,
        },
        {
            "ImageId": recent,
            "Visible": True,
            "ImageOwnerAlias": "aws-marketplace",
            "CreationDate": (NOW - timedelta(days=2)).isoformat(),
            "Marketplace": True,
        },
        {"ImageId": hidden, "Visible": False},
    ]
    referenced = [
        dict(instance(i), ImageId=image) for i, image in enumerate((old, old, recent, hidden), 1)
    ]
    linked = save_full_snapshot(
        directory,
        project,
        [instances(REGION, *referenced), instances(EMPTY)],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    large = [repo(f"repo-{i:02d}", "IMMUTABLE", False) for i in range(30)]
    full = save_full_snapshot(
        directory,
        project,
        [
            entry(IMAGES, REGION, images),
            entry(IMAGES, EMPTY, []),
            entry(
                REPOS,
                REGION,
                [repo("flag-me", "MUTABLE", False), repo("scan", "MUTABLE", True), *large],
            ),
            entry(REPOS, EMPTY, [repo("flag-me-other-region", "MUTABLE", None)]),
            entry(
                PATCH,
                REGION,
                {
                    "InstancePatchStates": [
                        {
                            "InstanceId": referenced[0]["InstanceId"],
                            "MissingCount": 3,
                            "FailedCount": 1,
                        }
                    ]
                },
            ),
        ],
        inventory_snapshot=linked,
    )
    start_phase(directory, "phase-1")
    server = build_server(project.slug, base=tmp_path)
    script = call_server_tool(server, "phase_start", phase_id=6)
    assert ("días" if es else "days") in script.split("6.6 |", 1)[1].split("6.7 |", 1)[0]

    def read(**kwargs):
        return clean_read(
            call_server_tool(server, "phase_facts", detail=True, item_id="6.6", **kwargs)
        )

    report = pages(read)
    first, detail = report[0], "\n".join(report[1:])
    assert len(report) >= 3
    assert (
        "3 imágenes de máquina, 33 repositorios" if es else "3 machine images, 33 repositories"
    ) in first
    assert ("Filtros: region, resources" if es else "Filters: region, resources") in first
    assert ("imágenes que referencian las tareas" if es else "images referenced by tasks") in first
    assert old in first
    image_label, repo_label, patch_label = (
        ("Imagen de máquina", "Repositorio", "Estado de parches")
        if es
        else ("Machine image", "Repository", "Patch status")
    )
    old_row, recent_row, hidden_row = data_rows(detail, image_label)
    assert all(
        f"[[evidence:{full}/{IMAGES}@{REGION}]]" in row for row in (old_row, recent_row, hidden_row)
    )
    assert all(
        f"[[evidence:{linked}/{EC2}@{REGION}]]" in row for row in (old_row, recent_row, hidden_row)
    )
    assert all(
        token in old_row
        for token in (
            "amazon",
            "601 días" if es else "601 days",
            "2 instancias" if es else "2 instances",
            "Pública: sí" if es else "Public: yes",
        )
    )
    assert all(
        token in recent_row
        for token in (
            "aws-marketplace",
            "2 días" if es else "2 days",
            "Marketplace: sí" if es else "Marketplace: yes",
        )
    )
    assert ("no visible" if es else "not visible") in hidden_row
    assert not any(
        word in detail.lower() for word in ("outdated", "old image", "obsoleta", "antigua")
    )
    repo_rows = data_rows(detail, repo_label)
    assert len(repo_rows) == 33
    assert all(f"[[evidence:{full}/{REPOS}@" in row for row in repo_rows)
    assert any(
        " | scan | " in row and ("al subir: sí" if es else "on push: yes") in row
        for row in repo_rows
    )
    assert any(
        " | repo-00 | " in row and ("inmutables" if es else "immutable") in row for row in repo_rows
    )
    [patch] = data_rows(detail, patch_label)
    assert ("faltantes: 3" if es else "missing: 3") in patch
    assert f"[[evidence:{full}/{PATCH}@{REGION}]]" in patch

    def detail_rows(**filters):
        return "\n".join(pages(read, **filters)[1:])

    assert data_rows(detail_rows(region=REGION, resources=[old]), image_label) == [old_row]
    assert len(data_rows(detail_rows(region=EMPTY), repo_label)) == 1
    assert not data_rows(detail_rows(region=REGION[:-2]), repo_label)
    assert not data_rows(detail_rows(resources=[old[:-1], "repo"]), image_label)
    [filtered_repo] = data_rows(detail_rows(resources=["flag-me"]), repo_label)
    assert " | flag-me | " in filtered_repo

    [state] = read_logbook(directory).findings().values()
    proposal = state.proposal
    assert state.undecided
    assert proposal.item_id == "6.6" and proposal.severity == "low"
    assert proposal.title == (
        "Etiquetas de imagen mutables sin análisis al subir"
        if es
        else "Mutable image tags without scan on push"
    )
    assert "flag-me" in proposal.description and "flag-me-other-region" not in proposal.description
    assert [citation.key for citation in proposal.citations] == [REPOS]
    call_server_tool(server, "phase_start", phase_id=6)
    assert list(read_logbook(directory).findings().values()) == [state]


@pytest.mark.parametrize("failed", [False, True])
def test_6_6_does_not_infer_patches_or_visibility_from_missing_evidence(tmp_path, failed):
    project = make_project(regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [instances(REGION, dict(instance(1), ImageId="ami-00000000000000001"))],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    records = [
        entry(
            "inspector2/account_status",
            REGION,
            {"accounts": [{"resourceState": {"ec2": {"status": "ENABLED"}}}]},
        )
    ]
    if failed:
        records.append(entry(IMAGES, REGION, None, status=CollectionStatus.error))
    save_full_snapshot(directory, project, records, inventory_snapshot=linked)
    server = build_server(project.slug, base=tmp_path)
    first = call_server_tool(server, "phase_facts", detail=True, item_id="6.6")
    assert "Patch status is not available in saved evidence" in first
    assert "patch status: patched" not in first.lower()
    assert "not visible" not in first
    assert "Machine image evidence is incomplete" in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_6_6_distinguishes_uncollected_inventory_from_inventory_without_image_ids(
    tmp_path, language
):
    empty, denied, absent = REGION, EMPTY, "eu-west-3"
    es = language == "es"
    project = make_project(language=language, regions=(empty, denied, absent))
    directory = create_project(project, base=tmp_path)
    linked = save_full_snapshot(
        directory,
        project,
        [
            instances(empty, instance(1)),
            entry(EC2, denied, None, status=CollectionStatus.access_denied),
        ],
        kind="inventory",
        started_at=NOW - timedelta(days=1),
    )
    save_full_snapshot(directory, project, [entry(IMAGES, empty, [])], inventory_snapshot=linked)
    server = build_server(project.slug, base=tmp_path)

    def read(region):
        return call_server_tool(server, "phase_facts", detail=True, item_id="6.6", region=region)

    missing = (
        "procedencia de imágenes no disponible: no se recopiló el inventario de instancias"
        if es
        else "image provenance unavailable: instance inventory not collected"
    )
    assert missing in read(denied).lower()
    assert missing in read(absent).lower()
    assert missing not in read(empty).lower()
    assert ("0 imágenes de máquina" if es else "0 machine images") in read(empty)
