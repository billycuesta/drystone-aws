import pytest

from drystone.logbook.citations import check_citation
from drystone.logbook.store import read_logbook
from drystone.mcp.server import build_server
from drystone.phases.progress import start_phase
from drystone.project.store import create_project
from tests.facts.test_edge_protection import CF, EDGE_WAF, REGION, WAF, edge_fixture
from tests.facts.test_load_balancer_exposure import ARN
from tests.mcp.test_reading import call_server_tool
from tests.mcp.test_segmentation_phase import entry, make_project, save_full_snapshot


def prepared_edge(tmp_path, language, *, empty=False, default_cert=False, shared_origin=False):
    saved = edge_fixture()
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
    call_server_tool(server, "phase_start", phase_id=2)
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
    pages = "\n".join(
        call_server_tool(server, "phase_facts", item_id="2.10", page=p) for p in (1, 2, 3)
    )
    assert all(
        x in pages
        for x in (summary, bypass, "edge-acl", "api-acl", "/cloudfront/distributions@global")
    )
    assert "viewer.example.test" in call_server_tool(
        server, "phase_facts", item_id="2.1", region="global"
    )
    assert "old.example.test" not in call_server_tool(
        server, "phase_facts", item_id="2.11", region="global"
    )
    empty, empty_directory = prepared_edge(tmp_path / "empty", language, empty=True)
    call_server_tool(empty, "phase_start", phase_id=2)
    output = call_server_tool(empty, "phase_facts", item_id="2.10")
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
    call_server_tool(server, "phase_start", phase_id=2)
    tls = call_server_tool(server, "phase_facts", item_id="2.11", region="global")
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
    rendered = call_server_tool(server, "phase_facts", item_id="2.10")
    assert rendered.count(ARN) == 1
    for origin in ("also-app", "app"):
        brief_origin = f"origin {origin}: dualstack.WEB.example.test. (Internet-facing ALB; web)"
        assert brief_origin in rendered[rendered.index(ARN) :]
    assert "[[evidence:" in rendered and "/elbv2/load_balancers@" in rendered
