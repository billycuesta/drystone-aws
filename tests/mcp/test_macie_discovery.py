"""Items 7.12 and 7.13 through the in-memory MCP client over saved synthetic evidence."""

from datetime import timedelta

import pytest

from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.project.store import create_project
from tests.mcp.test_data_store_inventory import EAST, WEST, regions, saved
from tests.mcp.test_plaintext_credentials import LAMBDA, MANAGER, SSM, marker
from tests.mcp.test_plaintext_credentials import evidence as marker_evidence
from tests.mcp.test_reading import (
    NOW,
    call_server_tool,
    make_project,
    save_full_snapshot,
    unalias,
    without_long_read_notice,
)
from tests.mcp.test_workload_inventory import data_rows, pages

SESSION = "macie2/session"
JOBS = "macie2/classification_jobs"
STATS = "macie2/finding_statistics"
ACTIONS = {
    SESSION: ("macie2:GetMacieSession",),
    JOBS: ("macie2:ListClassificationJobs",),
    STATS: ("macie2:GetFindingStatistics",),
}
PRIVATE = "customer/payroll/2026/passport-scan-DO-NOT-SHOW.png"
SAMPLE = "synthetic-sample-4111-1111-1111-1111"
JOB_A = "0123456789abcdef0123456789abcdef"
JOB_B = "fedcba9876543210fedcba9876543210"
BUCKET = "example-data-bucket"


def entry(key, data, *, region=EAST, status="collected"):
    return saved(key, region, data, ACTIONS[key][0], status).model_copy(
        update={
            "api_calls": ACTIONS[key],
            "error_message": PRIVATE if status != "collected" else None,
        }
    )


def session(state="ENABLED", region=EAST):
    # The saved session may carry opaque fields; none of them may be shown.
    body = (
        None
        if state is None
        else {"status": state, "serviceRole": f"arn:aws:iam::0:role/{PRIVATE}"}
    )
    return entry(SESSION, {"session": body}, region=region)


def job(job_id=JOB_A, **extra):
    return {
        "JobId": job_id,
        "JobStatus": "COMPLETE",
        "JobType": "ONE_TIME",
        "CreatedAt": "2026-01-02T03:04:05Z",
        "LastRunError": False,
        **extra,
    }


def stats(region=EAST, *, types=None, severities=None, buckets=None):
    def rows(values):
        return [{"Key": key, "Count": count} for key, count in values]

    return entry(
        STATS,
        {
            "ByType": rows(
                types
                if types is not None
                else [("SensitiveData:S3Object/Personal", 3), ("Policy:IAMUser/S3BucketPublic", 1)]
            ),
            "BySeverity": rows(severities if severities is not None else [("High", 3), ("Low", 1)]),
            "ByBucket": rows(buckets if buckets is not None else [(BUCKET, 4)]),
        },
        region=region,
    )


def review(tmp_path, language, entries, *, enabled=(EAST,), legacy=False, item="7.12"):
    project = make_project(account_id="000000000000", language=language, regions=(EAST,))
    directory = create_project(project, base=tmp_path)
    if legacy:
        name = save_full_snapshot(directory, project, [regions(*enabled), *entries])
    else:
        inventory = save_full_snapshot(
            directory,
            project,
            [regions(*enabled)],
            kind="inventory",
            started_at=NOW - timedelta(days=1),
        )
        name = save_full_snapshot(directory, project, entries, inventory_snapshot=inventory)
    server = build_server(project.slug, base=tmp_path)

    def tool(tool_name, **kwargs):
        return call_server_tool(server, tool_name, **kwargs)

    tool("phase_start", phase_id=1)
    tool("phase_start", phase_id=7)
    return (
        directory,
        name,
        tool,
        lambda **kwargs: without_long_read_notice(
            unalias(tool("phase_facts", item_id=item, **kwargs), "000000000000")
        ),
    )


def full_account(tmp_path, language, item):
    return review(
        tmp_path,
        language,
        [
            session("ENABLED"),
            entry(
                JOBS,
                [job(JOB_A), job(JOB_B, JobType="SCHEDULED", JobStatus="IDLE", LastRunError=True)],
            ),
            stats(),
            session(None, region=WEST),
            entry(JOBS, None, region=WEST, status="service_disabled"),
            entry(STATS, None, region=WEST, status="service_disabled"),
        ],
        enabled=(EAST, WEST),
        item=item,
    )


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_12_summary_limits_rows_filters_and_citations(tmp_path, language):
    es = language == "es"
    directory, name, tool, read = full_account(tmp_path, language, "7.12")
    first, *rest = pages(read)
    for label in (
        ("Resumen:", "habilitado=1", "no habilitado=1", "Trabajos de clasificación: 2")
        if es
        else ("Summary:", "enabled=1", "not enabled=1", "Classification jobs: 2")
    ):
        assert label in first
    for label in (
        (
            "Filtros:",
            "Límites:",
            "claves de objetos",
            "descubrimiento automatizado",
            "no propone ningún hallazgo",
        )
        if es
        else ("Filters:", "Limits:", "object keys", "Automated discovery", "proposes no findings")
    ):
        assert label in first
    assert f"[[evidence:{name}/{SESSION}@{EAST}]]" in first
    sessions = data_rows("\n".join(rest), "Sesión" if es else "Session")
    assert len(sessions) == 2
    assert any(
        ("No habilitado" if es else "Not enabled") in line and WEST in line for line in sessions
    )
    jobs = data_rows("\n".join(rest), "Trabajo" if es else "Job")
    assert len(jobs) == 2 and all(f"[[evidence:{name}/{JOBS}@{EAST}]]" in line for line in jobs)
    assert any(JOB_B in line and "SCHEDULED" in line and "IDLE" in line for line in jobs)
    combined = "\n".join([first, *rest])
    assert PRIVATE not in combined and "serviceRole" not in combined

    def detail(**filters):
        return data_rows("\n".join(pages(read, **filters)[1:]), "Trabajo" if es else "Job")

    assert len(detail(region=EAST)) == 2 and not detail(region=WEST)
    assert len(detail(resource_type="classification_job")) == 2
    assert [JOB_A in line for line in detail(resources=[JOB_A])] == [True]
    assert not detail(resources=[JOB_A[:-1]]) and not detail(region="us-east")
    assert not detail(resource_type="session")
    assert ("Filtros:" if es else "Filters:") in read(topic="resources")
    assert ("fuera de rango" if es else "out of range") in read(page=100)
    assert not any(
        s.proposal.item_id == "7.12" for s in read_logbook(directory).findings().values()
    )


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["missing", "legacy", "denied", "invalid", "unreadable_session"])
def test_7_12_gaps_are_limits_never_a_clean_or_inactive_reading(tmp_path, language, case):
    es = language == "es"
    entries = {
        "missing": [session("ENABLED")],
        "legacy": [session("ENABLED")],
        "denied": [session("ENABLED"), entry(JOBS, None, status="access_denied")],
        "invalid": [session("ENABLED"), entry(JOBS, [job(), {"JobId": PRIVATE}])],
        "unreadable_session": [entry(SESSION, None, status="access_denied"), entry(JOBS, [])],
    }[case]
    _, _, _, read = review(tmp_path, language, entries, legacy=case == "legacy")
    first, *rest = pages(read)
    gap = {
        "missing": ("Sin recopilar", "Not collected"),
        "legacy": ("Sin recopilar", "Not collected"),
        "denied": ("Acceso denegado", "Access denied"),
        "invalid": ("Evidencia malformada", "Malformed evidence"),
        "unreadable_session": ("Acceso denegado", "Access denied"),
    }[case][not es]
    assert gap in first
    assert ("no habilitado=0" if es else "not enabled=0") in first
    assert PRIVATE not in "\n".join([first, *rest])
    if case == "unreadable_session":
        assert ("desconocido=1" if es else "unknown=1") in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_13_combines_markers_and_counts_without_locations_or_object_names(tmp_path, language):
    es = language == "es"
    directory, name, tool, read = review(
        tmp_path,
        language,
        [
            marker_evidence(LAMBDA, [marker(n) for n in range(3)]),
            marker_evidence(MANAGER, []),
            session("ENABLED"),
            entry(JOBS, [job()]),
            stats(),
            session(None, region=WEST),
            entry(JOBS, None, region=WEST, status="service_disabled"),
            entry(STATS, None, region=WEST, status="service_disabled"),
        ],
        enabled=(EAST, WEST),
        item="7.13",
    )
    first, *rest = pages(read)
    for label in (
        (
            "Resumen:",
            "marcadores de credenciales=3",
            "hallazgos de Macie=4",
            "1 de 2 regiones",
            "Filtros:",
            "claves de objetos",
            "no propone ningún hallazgo",
            "solo se usa el detector",
            "7.7",
        )
        if es
        else (
            "Summary:",
            "credential markers=3",
            "Macie findings=4",
            "1 of 2 regions",
            "Filters:",
            "object keys",
            "proposes no findings",
            "only the detector is used",
            "7.7",
        )
    ):
        assert label in first
    body = "\n".join([first, *rest])
    detail_body = "\n".join(rest)
    groups = data_rows(detail_body, "Grupo de marcadores" if es else "Marker group")
    assert (
        len(groups) == 1
        and "Lambda" in groups[0]
        and "count=3" in groups[0].replace("recuento", "count")
    )
    assert f"[[evidence:{name}/{LAMBDA}@{EAST}]]" in groups[0]
    kinds = data_rows(detail_body, "Macie tipo" if es else "Macie type")
    assert len(kinds) == 2 and all(f"[[evidence:{name}/{STATS}@{EAST}]]" in line for line in kinds)
    assert any("SensitiveData:S3Object/Personal" in line and "3" in line for line in kinds)
    severities = data_rows(detail_body, "Macie gravedad" if es else "Macie severity")
    assert len(severities) == 2 and any(("Alta" if es else "High") in line for line in severities)
    buckets = data_rows(detail_body, "Macie bucket")
    assert len(buckets) == 1 and BUCKET in buckets[0] and "4" in buckets[0]
    assert ":function:" not in body and "Environment.Variables" not in body
    assert PRIVATE not in body

    def detail(label, **filters):
        return data_rows("\n".join(pages(read, **filters)[1:]), label)

    assert len(detail("Macie bucket", resource_type="macie_bucket")) == 1
    assert not detail("Macie bucket", region=WEST) and not detail("Macie bucket", resources=["x"])
    assert len(detail("Macie bucket", resources=[BUCKET])) == 1
    assert not detail("Macie bucket", resource_type="macie_type")
    assert len(detail("Grupo de marcadores" if es else "Marker group", resources=["lambda"])) == 1
    assert not any(
        s.proposal.item_id == "7.13" for s in read_logbook(directory).findings().values()
    )


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("case", ["inactive", "unread", "invalid_bucket", "mismatch", "legacy"])
def test_7_13_without_usable_counts_uses_only_the_detector_and_says_so(tmp_path, language, case):
    es = language == "es"
    entries = [marker_evidence(LAMBDA, [marker(1)])]
    if case == "inactive":
        entries += [session(None), entry(JOBS, None, status="service_disabled")]
        entries += [entry(STATS, None, status="service_disabled")]
    elif case == "unread":
        entries += [session("ENABLED"), entry(STATS, None, status="access_denied")]
    elif case == "invalid_bucket":
        entries += [session("ENABLED"), stats(buckets=[(PRIVATE, 1)])]
    elif case == "mismatch":
        entries += [session("ENABLED"), stats(severities=[("High", 1)])]
    else:
        entries += [session("ENABLED")]
    _, _, _, read = review(tmp_path, language, entries, item="7.13", legacy=case == "legacy")
    first, *rest = pages(read)
    body = "\n".join([first, *rest])
    assert PRIVATE not in body
    assert ("marcadores de credenciales=1" if es else "credential markers=1") in first
    if case == "mismatch":
        assert ("difieren" if es else "differ") in first
        assert ("hallazgos de Macie=4" if es else "Macie findings=4") in first
    else:
        assert ("solo se usa el detector" if es else "only the detector is used") in first
        assert ("leídos en 0 de 1 regiones" if es else "read in 0 of 1 regions") in first
        assert not data_rows(body, "Macie bucket") and not data_rows(
            body, "Macie tipo" if es else "Macie type"
        )
    assert ("no demuestra" if es else "does not establish") in first


@pytest.mark.parametrize("language", ["en", "es"])
def test_7_12_and_7_13_never_show_object_keys_samples_or_finding_bodies(tmp_path, language):
    hostile = [
        session("ENABLED"),
        entry(JOBS, [job(), {**job(JOB_B), "name": SAMPLE, "bucketDefinitions": [PRIVATE]}]),
        entry(
            STATS,
            {
                "ByType": [
                    {"Key": "SensitiveData:S3Object/Personal", "Count": 2, "Sample": SAMPLE}
                ],
                "BySeverity": [{"Key": "High", "Count": 2}],
                "ByBucket": [{"Key": BUCKET, "Count": 2}],
            },
        ),
        marker_evidence(
            SSM, {"coverage": "partial", "limits": {"oversized_values": 1}, "markers": []}
        ),
    ]
    for item in ("7.12", "7.13"):
        directory, _, tool, read = review(tmp_path / item, language, hostile, item=item)
        first, *rest = pages(read)
        body = "\n".join([first, *rest, tool("phase_status")])
        assert PRIVATE not in body and SAMPLE not in body
        for key in ("bucketDefinitions", "Sample"):
            assert key not in body
        assert SAMPLE not in (directory / "logbook.jsonl").read_text()


@pytest.mark.parametrize("language", ["en", "es"])
def test_large_accounts_page_every_job_and_bucket_completely(tmp_path, language):
    es = language == "es"
    jobs = [job(f"{n:032x}") for n in range(70)]
    buckets = [(f"example-bucket-{n:03d}", 1) for n in range(120)]
    entries = [
        session("ENABLED"),
        entry(JOBS, jobs),
        stats(
            buckets=buckets,
            types=[("SensitiveData:S3Object/Personal", 120)],
            severities=[("High", 120)],
        ),
    ]
    _, _, _, read = review(tmp_path / "a", language, entries, item="7.12")
    first, *rest = pages(read)
    assert len(rest) > 1
    assert len(data_rows("\n".join(rest), "Trabajo" if es else "Job")) == 70
    assert ("Trabajos de clasificación: 70" if es else "Classification jobs: 70") in first
    _, _, _, read = review(tmp_path / "b", language, entries, item="7.13")
    first, *rest = pages(read)
    assert len(rest) > 1
    assert len(data_rows("\n".join(rest), "Macie bucket")) == 120
    assert ("hallazgos de Macie=120" if es else "Macie findings=120") in first


HOSTILE_TYPE = "SensitiveData:S3Object/payroll-passport-scan.png"


@pytest.mark.parametrize("language", ["en", "es"])
@pytest.mark.parametrize("item", ["7.12", "7.13"])
def test_saved_free_form_finding_type_is_malformed_and_never_shown(tmp_path, language, item):
    hostile = [
        session("ENABLED"),
        entry(JOBS, [job()]),
        stats(types=[(HOSTILE_TYPE, 2), ("SensitiveData:S3Object/Personal", 1)]),
    ]
    directory, _, tool, read = review(tmp_path, language, hostile, item=item)
    body = "\n".join([*pages(read), tool("phase_status")])
    assert "payroll-passport-scan" not in body
    if item == "7.13":
        assert ("Malformed evidence" if language == "en" else "Evidencia malformada") in body
    assert "payroll-passport-scan" not in (directory / "logbook.jsonl").read_text()


def test_saved_job_id_must_have_the_32_hex_form(tmp_path):
    _, _, _, read = review(tmp_path, "en", [session("ENABLED"), entry(JOBS, [job("abc123")])])
    assert "Malformed evidence" in "\n".join(pages(read))
