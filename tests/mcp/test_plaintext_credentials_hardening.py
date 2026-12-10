"""Exercise the item 7.7 security follow-up against saved synthetic evidence."""

import errno
import os
from pathlib import Path
from time import perf_counter

import pytest

from drystone.logbook.store import append, read_logbook
from tests.mcp.test_data_store_inventory import EAST, WEST
from tests.mcp.test_plaintext_credentials import (
    LAMBDA,
    MANAGER,
    SSM,
    evidence,
    marker,
    project_review,
)
from tests.mcp.test_shared_accounts import SECRET, SECRETS, capture, document
from tests.mcp.test_workload_inventory import data_rows, pages

KEY_FILE = ".credential-marker-key"


def proposals(directory):
    return [s.proposal for s in read_logbook(directory).findings().values()]


def locations(resource, field, *, path="Environment.Variables"):
    return {**marker(1), "location": {"resource": resource, "field": field, "path": path}}


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_7_caps_review_per_source_region_and_starts_promptly(tmp_path, language):
    es = language == "es"
    rows = [marker(n) for n in range(2000)]
    west = [locations(f"arn:aws:lambda:{WEST}:000000000000:function:example-west", "APP_KEY")]
    east_data = (
        {"coverage": "partial", "limits": {"oversized_values": 3}, "markers": rows} if es else rows
    )
    directory, name, tool, read = project_review(
        tmp_path,
        language,
        [
            evidence(LAMBDA, east_data),
            evidence(LAMBDA, west, region=WEST),
            evidence(SSM, [{**marker(1), "location": {"resource": "/app/main", "field": "Value"}}]),
        ],
        enabled=(EAST, WEST),
    )
    start = perf_counter()
    script = tool("phase_start", phase_id=7)
    elapsed = perf_counter() - start
    print(f"2000 markers: phase_start took {elapsed:.3f}s")
    assert elapsed < 5  # Headroom for CI; the regression took tens of seconds.
    assert (
        "500 marcadores por fuente y región" if es else "500 markers per source and region"
    ) in script
    first = read()
    overflow = "1500 marcadores omitidos" if es else "1500 markers omitted"
    assert ("Resumen: 502 marcadores" if es else "Summary: 502 markers") in first
    assert ("Cobertura incompleta" if es else "Coverage incomplete") in first
    assert overflow in first
    if es:
        assert "3 valores o datos de arranque demasiado grandes" in first
    label = "Marcador" if es else "Marker"
    assert data_rows(first, label)
    east = data_rows(read(page=2, region=EAST, resource_type="lambda"), label)
    assert east and all(f"[[evidence:{name}/{LAMBDA}@{EAST}]]" in row for row in east)
    filtered = pages(read, region=WEST, resource_type="lambda")
    assert overflow in filtered[0]  # Filters do not hide the review limit.
    assert len(data_rows("\n".join(filtered[1:]), label)) == 1
    assert any(
        overflow in page and f"[[evidence:{name}/{LAMBDA}@{EAST}]]" in page for page in filtered[1:]
    )
    findings = proposals(directory)
    assert len(findings) == len({p.category for p in findings}) == 502
    assert [p.finding_id for p in findings] == [f"H-{n}" for n in range(1, 503)]
    tool("phase_start", phase_id=7)
    assert proposals(directory) == findings


def test_7_7_spanish_preview_retains_citations_with_combined_limits(tmp_path):
    arn = f"arn:aws:lambda:{EAST}:000000000000:function:example-app"
    rows = [locations(arn, "APP_KEY")] * 501
    sources = [
        evidence(
            LAMBDA, {"coverage": "partial", "limits": {"oversized_values": 20}, "markers": rows}
        ),
        evidence(
            SSM, {"coverage": "partial", "limits": {"reserved_parameter_names": 20}, "markers": []}
        ),
        evidence(MANAGER, [{"ARN": SECRET}]),
    ]
    unavailable = {
        WEST: "error",
        "us-west-2": "access_denied",
        "eu-west-2": "service_disabled",
        "eu-central-1": "collected",  # Present evidence of the wrong shape.
    }
    for region, status in unavailable.items():
        sources.extend(
            evidence(
                key,
                ["synthetic wrong shape"] if status == "collected" else None,
                region=region,
                status=status,
            )
            for key in (LAMBDA, MANAGER)
        )
    directory, name, tool, read = project_review(
        tmp_path, "es", sources, enabled=(EAST, *unavailable, "ap-south-1")
    )
    (directory / KEY_FILE).mkdir()
    tool("phase_start", phase_id=7)
    first = read()
    for limit in (
        "Repare el archivo",
        "1 marcador omitido",
        "20 nombres reservados",
        "20 valores o datos de arranque demasiado grandes",
        "Acceso denegado",
        "Error de recopilación",
        "Evidencia no válida",
    ):
        assert limit in first
    preview = data_rows(first, "Marcador")
    assert preview and f"[[evidence:{name}/{LAMBDA}@{EAST}]]" in preview[0]


def test_7_7_batches_2000_proposals_without_hiding_retained_rows(tmp_path):
    entries = []
    for region in (EAST, WEST):
        arn = f"arn:aws:lambda:{region}:000000000000:function:"
        lambdas = [locations(f"{arn}example-{n}", "APP_KEY") for n in range(500)]
        params = [locations(f"/example/key-{n}", "Value", path=None) for n in range(500)]
        entries.extend(
            (evidence(LAMBDA, lambdas, region=region), evidence(SSM, params, region=region))
        )
    directory, name, tool, read = project_review(tmp_path, "en", entries, enabled=(EAST, WEST))
    start = perf_counter()
    tool("phase_start", phase_id=7)
    elapsed = perf_counter() - start
    print(f"2000 admitted proposals: phase_start took {elapsed:.3f}s")
    assert elapsed < 5
    findings = proposals(directory)
    assert len(findings) == len({p.category for p in findings}) == 2000
    assert {c.snapshot for p in findings for c in p.citations} == {name}
    assert "Summary: 2000 markers" in read()
    assert "markers omitted" not in read()


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_7_withholds_token_shaped_and_nonconservative_names(tmp_path, language):
    # Invented names chosen not to match the old configuration-value detector.
    hex_name = "abcdef0123456789"
    mixed = "Pa2Ba2Ca2Da2Ea2F"
    long_field = "field_" + "a" * 59
    long_path = "/app/" + "/".join(["parameter"] * 25 + ["x"])
    arn = f"arn:aws:lambda:{EAST}:000000000000:function:"
    directory, _, tool, read = project_review(
        tmp_path,
        language,
        [
            evidence(
                LAMBDA,
                [
                    locations(arn + f"fake-{hex_name}", hex_name),
                    locations(arn + f"fake-{mixed}", mixed),
                    locations(arn + "fake--function", long_field),
                    locations(arn + "example-app", "APP_KEY"),
                ],
            ),
            evidence(
                SSM,
                [
                    locations(path, "Value", path=None)
                    for path in (f"/app/{mixed}", long_path, "/app/DbKey")
                ],
            ),
        ],
    )
    tool("phase_start", phase_id=7)
    logbook = (directory / "logbook.jsonl").read_text()
    first, *rest = pages(read)
    detail = "\n".join(rest)
    label = "Marcador" if language == "es" else "Marker"
    placeholder = "[no disponible]" if language == "es" else "[unavailable]"
    rows = data_rows(detail, label)
    assert len(rows) == 7
    assert [row.count(placeholder) for row in rows] == [2, 2, 2, 0, 2, 2, 1]
    for withheld in (hex_name, mixed, long_field, long_path, "fake--function"):
        assert withheld not in detail + first + logbook
    for shown in ("example-app", "APP_KEY", "parameter/app/DbKey"):
        assert shown in detail and shown in logbook


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize(
    "invalid", ["short", "permissions", "symlink", "directory", "fifo", "link_unsupported"]
)
def test_7_7_bad_key_does_not_block_phase_or_other_proposals(
    tmp_path, monkeypatch, language, invalid
):
    es = language == "es"
    public = SECRET + "-public"
    directory, _, tool, read = project_review(
        tmp_path,
        language,
        [
            evidence(LAMBDA, [marker(1)]),
            evidence(MANAGER, [{"ARN": SECRET}, {"ARN": public}]),
            capture(
                SECRETS,
                {
                    SECRET: {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue"),
                    },
                    public: {
                        "Status": "collected",
                        "Document": document("secretsmanager:GetSecretValue", "*"),
                    },
                },
            ),
        ],
    )
    path = directory / KEY_FILE
    stale = directory / f"{KEY_FILE}.stale"
    stale.write_bytes(b"synthetic incomplete temporary key")
    if invalid == "directory":
        path.mkdir()
    elif invalid == "symlink":
        path.symlink_to(tmp_path / "missing-target")
    elif invalid == "fifo":
        os.mkfifo(path, 0o600)
    elif invalid == "link_unsupported":
        link = os.link

        def unsupported(src, dst, *args, **kwargs):
            if Path(dst) == path:
                raise OSError(errno.ENOTSUP, "synthetic filesystem without hard links")
            return link(src, dst, *args, **kwargs)

        monkeypatch.setattr(os, "link", unsupported)
    else:
        path.write_bytes(b"x" * (31 if invalid == "short" else 32))
        path.chmod(0o600 if invalid == "short" else 0o644)
    for _ in range(2):  # Fresh start and resume both keep the rest of the phase alive.
        script = tool("phase_start", phase_id=7)
        warning = "Repare el archivo" if es else "Repair the key file"
        assert warning in script and KEY_FILE in script and "7.11 |" in script
        if invalid != "link_unsupported":
            assert warning in read()
        assert [p.item_id for p in proposals(directory)] == ["7.6", "7.6", "7.11"]
        assert not list(directory.glob(f"{KEY_FILE}.*"))
    assert (path.exists() or path.is_symlink()) is (invalid != "link_unsupported")


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_7_key_loss_preserves_decisions_and_warns_on_first_page(tmp_path, language):
    directory, _, tool, read = project_review(tmp_path, language, [evidence(LAMBDA, [marker(1)])])
    tool("phase_start", phase_id=7)
    (finding,) = proposals(directory)
    append(
        directory,
        {
            "type": "finding_discarded",
            "finding_id": finding.finding_id,
            "reason": "False positive",
            "source_turn_id": "auditor-decision-1",
        },
    )
    key = directory / KEY_FILE
    stale = directory / f"{KEY_FILE}.stale"
    stale.hardlink_to(key)
    original = key.read_bytes()
    key.unlink()
    warning = (
        "Las decisiones no son estables tras perder la clave"
        if language == "es"
        else "Decisions are not stable after key loss"
    )
    assert warning in read()  # Read-only facts can warn before another start.
    assert warning in tool("phase_start", phase_id=7)
    assert warning in read()
    assert not key.exists() and not stale.exists()
    assert proposals(directory) == [finding]
    assert read_logbook(directory).findings()[finding.finding_id].discard.reason == "False positive"
    key.write_bytes(original)
    key.chmod(0o600)
    assert warning not in tool("phase_start", phase_id=7)
    assert warning not in read()
    assert proposals(directory) == [finding]
