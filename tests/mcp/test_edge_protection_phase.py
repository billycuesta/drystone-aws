import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_edge_protection import CF, EDGE_WAF, REGION, WAF, edge_fixture
from tests.facts.test_load_balancer_exposure import ARN
from tests.mcp.test_reading import call_server_tool, unalias
from tests.mcp.test_segmentation_phase import entry, make_project, save_full_snapshot


def read_call(server, name, **kwargs):
    """Call a tool; facts in detail mode, and the own-account alias read back as the account id."""
    if name in ("phase_facts",):
        kwargs.setdefault("detail", True)
    return unalias(call_server_tool(server, name, **kwargs))


def prepared_edge(
    tmp_path, language, *, empty=False, default_cert=False, shared_origin=False, viewer_policy=None
):
    saved = edge_fixture()
    if viewer_policy is not None:
        saved[CF, "global"][0]["DefaultCacheBehavior"] = {"ViewerProtocolPolicy": viewer_policy}
        saved[CF, "global"][0]["CacheBehaviors"] = []
    if shared_origin:
        origins = saved[CF, "global"][0]["Origins"]
        origins.append(dict(origins[0], Id="also-app"))
    if default_cert:
        default, _, custom = saved[CF, "global"]
        default["ViewerCertificate"] = {
            "CloudFrontDefaultCertificate": True,
            "MinimumProtocolVersion": "TLSv1",
        }
        custom["ViewerCertificate"] = {
            "CloudFrontDefaultCertificate": False,
            "ACMCertificateArn": "custom-cert",
            "MinimumProtocolVersion": "TLSv1.1_2016",
        }
    if empty:
        for ref in saved:
            if ref[0] in (CF, EDGE_WAF, WAF):
                saved[ref] = []
    project = make_project(language=language, regions=(REGION,))
    directory = create_project(project, base=tmp_path)
    save_full_snapshot(
        directory,
        project,
        [entry(key, region, rows) for (key, region), rows in saved.items()],
    )
    start_phase(directory, "phase-1")
    return build_server(project.slug, base=tmp_path), directory


@pytest.mark.parametrize(
    ("language", "summary", "bypass", "no_controls"),
    [
        ("en", "Summary", "Bypassable", "No CloudFront distributions or WAF web ACLs"),
        (
            "es",
            "Resumen",
            "Eludible",
            "No se observaron distribuciones de CloudFront ni ACL web de WAF",
        ),
    ],
)
def test_edge_pages_and_proposed_findings(tmp_path, language, summary, bypass, no_controls):
    server, directory = prepared_edge(tmp_path / "configured", language)
    read_call(server, "phase_start", phase_id=2)
    states = read_logbook(directory).findings().values()
    assert {state.proposal.category: state.proposal.severity for state in states} == {
        "obsolete_tls_accepted": "medium",
        "bypassable_cloudfront_origin": "medium",
        "internet_entry_without_waf": "low",
    }
    for state in states:
        assert state.undecided
        assert state.proposal.citations and all(
            check_citation(directory, citation).status.value == "collected"
            for citation in state.proposal.citations
        )
        if state.proposal.category == "obsolete_tls_accepted":
            assert all(
                x in state.proposal.description
                for x in ("old.example.test", "TLSv1.1_2016", "listener-web")
            )
    pages = "\n".join(read_call(server, "phase_facts", item_id="2.10", page=p) for p in (1, 2, 3))
    assert all(
        x in pages
        for x in (summary, bypass, "edge-acl", "api-acl", "/cloudfront/distributions@global")
    )
    assert "viewer.example.test" in read_call(server, "phase_facts", item_id="2.1", region="global")
    assert "old.example.test" not in read_call(
        server, "phase_facts", item_id="2.11", region="global"
    )
    empty, empty_directory = prepared_edge(tmp_path / "empty", language, empty=True)
    read_call(empty, "phase_start", phase_id=2)
    output = read_call(empty, "phase_facts", item_id="2.10")
    assert no_controls in output and "[[evidence:" in output
    assert not read_logbook(empty_directory).by_type("item_reviewed")


@pytest.mark.parametrize(
    ("language", "label", "limit", "custom_row", "custom_finding"),
    [
        (
            "en",
            "default CloudFront certificate (*.cloudfront.net)",
            "The minimum protocol cannot be raised without a custom certificate.",
            "CloudFront no-waf (global), nowaf.cloudfront.net: Obsolete TLS accepted. "
            "Minimum TLS policy: TLSv1.1_2016; SSL support: Unknown; "
            "certificate ARNs: custom-cert.",
            "no-waf (global): policy TLSv1.1_2016 accepts TLS older than 1.2.",
        ),
        (
            "es",
            "certificado predeterminado de CloudFront (*.cloudfront.net)",
            "El protocolo mínimo no se puede elevar sin un certificado personalizado.",
            "CloudFront no-waf (global), nowaf.cloudfront.net: Acepta TLS obsoleto. "
            "Política TLS mínima: TLSv1.1_2016; compatibilidad SSL: Desconocido; "
            "ARN de certificados: custom-cert.",
            "no-waf (global): la política TLSv1.1_2016 acepta TLS anterior a 1.2.",
        ),
    ],
)
def test_default_cloudfront_certificate_is_explained(
    tmp_path, language, label, limit, custom_row, custom_finding
):
    server, directory = prepared_edge(tmp_path, language, default_cert=True)
    read_call(server, "phase_start", phase_id=2)
    tls = read_call(server, "phase_facts", item_id="2.11", region="global")
    default_row = next(
        line for line in tls.splitlines() if line.startswith("CloudFront edge (global)")
    )
    assert label in default_row and limit in default_row
    assert custom_row in tls.splitlines()
    assert "/cloudfront/distributions@global]]" in tls
    proposal = next(
        state.proposal
        for state in read_logbook(directory).findings().values()
        if state.proposal.category == "obsolete_tls_accepted"
    )
    default_finding = next(
        line for line in proposal.description.splitlines() if line.startswith("edge (global):")
    )
    assert label in default_finding and "TLSv1" in default_finding
    assert custom_finding in proposal.description.splitlines()
    assert any((ref.key, ref.region) == (CF, "global") for ref in proposal.citations)


def test_2_10_repeated_origin_balancer_uses_name_after_first_arn(tmp_path):
    server, _ = prepared_edge(tmp_path, "en", shared_origin=True)
    rendered = read_call(server, "phase_facts", item_id="2.10")
    assert rendered.count(ARN) == 1
    for origin in ("also-app", "app"):
        brief_origin = f"origin {origin}: dualstack.WEB.example.test. (Internet-facing ALB; web)"
        assert brief_origin in rendered[rendered.index(ARN) :]
    assert "[[evidence:" in rendered and "/elbv2/load_balancers@" in rendered


@pytest.mark.parametrize("language, phrase", [("en", "not checked"), ("es", "no comprobado")])
def test_2_11_missing_viewer_policy_is_not_inferred_from_tls(tmp_path, language, phrase):
    server, _ = prepared_edge(tmp_path, language)
    output = read_call(server, "phase_facts", item_id="2.11", region="global")
    assert phrase in output
    assert "[[evidence:" in output and "/cloudfront/distributions@global" in output


@pytest.mark.parametrize(
    "language, encrypted, unchecked",
    [("en", "encrypted", "not checked"), ("es", "cifrado", "no comprobado")],
)
def test_7_8_cites_viewer_legs_separately_and_limits_page_one(
    tmp_path, language, encrypted, unchecked
):
    server, _ = prepared_edge(tmp_path, language)
    first = read_call(server, "phase_facts", item_id="7.8", page=1)
    assert unchecked in first and "[[evidence:" in first
    assert "/cloudfront/distributions@global" in first
    assert ("Limit:" if language == "en" else "Límite:") in first


@pytest.mark.parametrize(
    "language, policy, phrase",
    [
        ("en", "https-only", "encrypted (HTTPS required"),
        ("es", "https-only", "cifrado (HTTPS obligatorio"),
        ("en", "allow-all", "not encrypted (HTTP allowed)"),
        ("es", "allow-all", "no cifrado (HTTP permitido)"),
    ],
)
def test_7_8_saved_viewer_policy_rows_are_cited(tmp_path, language, policy, phrase):
    server, _ = prepared_edge(tmp_path, language, viewer_policy=policy)
    pages = "\n".join(
        read_call(server, "phase_facts", item_id="7.8", page=page) for page in (1, 2, 3)
    )
    assert phrase in pages
    assert "distribution" in pages or "Distribución" in pages
    assert "/cloudfront/distributions@global" in pages
    filtered = read_call(server, "phase_facts", item_id="7.8", resource_type="s3_bucket")
    assert "CloudFront distribution edge" not in filtered
    assert "Distribución CloudFront edge" not in filtered
