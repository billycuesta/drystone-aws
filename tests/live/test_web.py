import http.client
from datetime import UTC, datetime

import pytest

from drystone.live.web import FetchResponse, WebReadError, read_url
from drystone.logbook.store import read_logbook
from drystone.project.models import ClientContext, Contact, ContextModel, ProjectModel
from drystone.project.store import create_project, save_context


def make_project(tmp_path, *, context=None):
    base = tmp_path / "projects"
    project = ProjectModel(
        slug="acme",
        name="Acme Review",
        account_id="123456789012",
        partition="aws",
        profile="audit",
        framework="none",
        created_at=datetime(2025, 1, 1, tzinfo=UTC),
        last_opened_at=datetime(2025, 1, 1, tzinfo=UTC),
    )
    project_dir = create_project(project, base=base)
    if context is not None:
        save_context("acme", context, base=base)
    return project_dir


def test_body_http_exception_is_logged_as_refused(tmp_path):
    project_dir = make_project(tmp_path)

    class BrokenBody:
        def read(self, size):
            raise http.client.IncompleteRead(b"partial")

        def close(self):
            pass

    response = FetchResponse(
        status=200,
        headers={"Content-Type": "text/plain"},
        body=BrokenBody(),
    )

    with pytest.raises(WebReadError, match="response read failed"):
        read_url(
            project_dir,
            "https://docs.example/page",
            resolver=public_resolver,
            fetcher=lambda *args: response,
        )

    assert read_logbook(project_dir).entries[-1].type == "web_read"
    assert read_logbook(project_dir).entries[-1].outcome == "refused"


def test_total_read_deadline_spans_redirects(tmp_path, monkeypatch):
    import drystone.live.web as web

    project_dir = make_project(tmp_path)
    clock = [0.0]
    monkeypatch.setattr(web.time, "monotonic", lambda: clock[0])
    requested = []
    start_url = "https://docs.example/page"

    def fetcher(url, *_args):
        requested.append(url)
        clock[0] = web.WEB_TOTAL_TIMEOUT_SECONDS + 1
        return FetchResponse(302, {"Location": "/slow"}, b"")

    with pytest.raises(WebReadError, match="Total page read time limit"):
        read_url(
            project_dir,
            start_url,
            resolver=public_resolver,
            fetcher=fetcher,
        )

    assert requested == [start_url]
    assert read_logbook(project_dir).entries[-1].outcome == "refused"


def test_non_https_url_is_refused_before_fetch(tmp_path):
    project_dir = make_project(tmp_path)
    fetch_calls = []
    resolver_calls = []

    def resolver(host):
        resolver_calls.append(host)
        return ["93.184.216.34"]

    def fetcher(url, addresses, timeout):
        fetch_calls.append(url)
        raise AssertionError("refused URL must not reach the fetcher")

    with pytest.raises(WebReadError, match="https"):
        read_url(
            project_dir,
            "http://docs.example/guide",
            resolver=resolver,
            fetcher=fetcher,
        )
    assert fetch_calls == []
    assert resolver_calls == []


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pass@docs.example/guide",
        "https://docs.example:8443/guide",
        "https://localhost/guide",
        "https://docs.local/guide",
        "https://api.internal/guide",
        "https://admin.localhost/guide",
        "https://93.184.216.34/guide",
        "https://[2606:2800:220:1:248:1893:25c8:1946]/guide",
    ],
)
def test_unsafe_authority_is_refused_before_fetch_or_resolution(tmp_path, url):
    project_dir = make_project(tmp_path)
    resolver_calls = []
    fetch_calls = []

    def resolver(host):
        resolver_calls.append(host)
        return ["93.184.216.34"]

    def fetcher(url, addresses, timeout):
        fetch_calls.append(url)
        raise AssertionError("unsafe URL must not reach fetcher")

    with pytest.raises(WebReadError):
        read_url(project_dir, url, resolver=resolver, fetcher=fetcher)
    assert resolver_calls == []
    assert fetch_calls == []


def test_project_identifiers_collect_account_names_and_client_domains(tmp_path):
    from drystone.live.web import project_identifiers

    context = ContextModel(
        client=ClientContext(
            name="Acme Industries",
            business_description=(
                "Customer portal https://portal.acme.example; email sales@acme.example"
            ),
        ),
        contacts=[Contact(name="Riley Auditor", email="riley@acme.example")],
    )
    project_dir = make_project(tmp_path, context=context)
    identifiers = set(project_identifiers(project_dir))
    assert {"123456789012", "Acme Review", "Acme Industries", "Riley Auditor"} <= identifiers
    assert {"portal.acme.example", "acme.example"} <= identifiers


def _assert_identifier_url_refused(project_dir, url, identifier):
    resolver_calls = []
    fetch_calls = []

    def resolver(host):
        resolver_calls.append(host)
        return ["93.184.216.34"]

    def fetcher(request_url, addresses, timeout):
        fetch_calls.append(request_url)
        raise AssertionError("identifier-bearing URL must be refused before fetch")

    with pytest.raises(WebReadError, match="identifier|encoding"):
        read_url(
            project_dir,
            url,
            extra_identifiers=(identifier,),
            resolver=resolver,
            fetcher=fetcher,
        )
    assert resolver_calls == []
    assert fetch_calls == []


def test_identifier_in_form_encoded_query_is_refused(tmp_path):
    _assert_identifier_url_refused(
        make_project(tmp_path),
        "https://example.com/s?q=Acme+Corp",
        "Acme Corp",
    )


def test_identifier_in_repeatedly_encoded_query_plus_is_refused(tmp_path):
    _assert_identifier_url_refused(
        make_project(tmp_path),
        "https://example.com/s?q=Acme%25252BCorp",
        "Acme Corp",
    )


def test_identifier_in_double_percent_encoded_query_is_refused(tmp_path):
    _assert_identifier_url_refused(
        make_project(tmp_path),
        "https://example.com/s?q=%2541cme%2520Corp",
        "Acme Corp",
    )


@pytest.mark.parametrize(
    "form",
    ["acme-corp", "acme_corp", "acme.corp", "acmecorp"],
)
def test_identifier_space_separator_forms_are_refused(tmp_path, form):
    _assert_identifier_url_refused(
        make_project(tmp_path),
        f"https://example.com/s/{form}",
        "Acme Corp",
    )


def test_url_still_encoded_after_decode_bound_is_refused(tmp_path):
    _assert_identifier_url_refused(
        make_project(tmp_path),
        "https://example.com/s?q=Acme%25252520Corp",
        "Acme Corp",
    )


def test_identifier_in_percent_encoded_url_is_refused_before_dns(tmp_path):
    project_dir = make_project(tmp_path)
    resolver_calls = []
    fetch_calls = []

    def resolver(host):
        resolver_calls.append(host)
        return ["93.184.216.34"]

    def fetcher(url, addresses, timeout):
        fetch_calls.append(url)
        raise AssertionError("identifier-bearing URL must not reach fetcher")

    with pytest.raises(WebReadError, match="identifier"):
        read_url(
            project_dir,
            "https://docs.example/%41cme%20Review?ref=public",
            extra_identifiers=("acme review",),
            resolver=resolver,
            fetcher=fetcher,
        )
    assert resolver_calls == []
    assert fetch_calls == []


def test_percent_encoded_short_identifier_is_ignored_after_decoding(tmp_path):
    response = FakeResponse(headers={"Content-Type": "text/plain"}, body=b"public")
    result = read_url(
        make_project(tmp_path),
        "https://docs.example/%61bc",
        extra_identifiers=("%61bc",),
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    assert result.text == "public"


def test_dns_refuses_when_any_answer_is_not_public(tmp_path):
    project_dir = make_project(tmp_path)
    resolver_calls = []
    fetch_calls = []

    def resolver(host):
        resolver_calls.append(host)
        return ["93.184.216.34", "10.12.0.7"]

    def fetcher(url, addresses, timeout):
        fetch_calls.append(url)
        raise AssertionError("unsafe DNS answer must not reach fetcher")

    with pytest.raises(WebReadError):
        read_url(
            project_dir,
            "https://docs.example/guide",
            resolver=resolver,
            fetcher=fetcher,
        )
    assert resolver_calls == ["docs.example"]
    assert fetch_calls == []


def test_dns_empty_result_is_refused_before_fetch(tmp_path):
    project_dir = make_project(tmp_path)
    fetch_calls = []

    def fetcher(url, addresses, timeout):
        fetch_calls.append(url)
        raise AssertionError("unresolved host must not reach fetcher")

    with pytest.raises(WebReadError):
        read_url(
            project_dir,
            "https://docs.example/guide",
            resolver=lambda host: [],
            fetcher=fetcher,
        )
    assert fetch_calls == []


class FakeResponse:
    def __init__(self, status=200, headers=None, body=b""):
        from io import BytesIO

        self.status = status
        self.headers = headers or {}
        self.body = BytesIO(body)
        self.closed = False

    def close(self):
        self.closed = True
        self.body.close()


def public_resolver(host):
    return ["93.184.216.34"]


def test_fetches_one_allowed_page_with_timeout_and_extracts_html(tmp_path):
    project_dir = make_project(tmp_path)
    url = "https://docs.example/guide"
    response = FakeResponse(
        headers={"Content-Type": "text/html; charset=utf-8"},
        body=b"<p>Hello <b>world</b></p><script>do not show</script><style>.secret{}</style>",
    )
    calls = []

    def fetcher(request_url, addresses, timeout):
        calls.append((request_url, addresses, timeout))
        return response

    read = read_url(project_dir, url, resolver=public_resolver, fetcher=fetcher)
    assert read.final_url == url
    assert read.text == "Hello world"
    assert calls == [(url, ("93.184.216.34",), 20)]
    assert response.closed


@pytest.mark.parametrize(
    "content_type, body, expected",
    [
        ("text/html", b"<p>Readable</p>", "Readable"),
        ("text/plain", b"Readable text", "Readable text"),
        ("application/json", b'{"key":"value"}', '{"key":"value"}'),
        ("application/xml", b"<root>Readable</root>", "Readable"),
        ("text/xml", b"<root>Readable</root>", "Readable"),
    ],
)
def test_accepts_each_allowed_content_type(tmp_path, content_type, body, expected):
    project_dir = make_project(tmp_path)
    response = FakeResponse(headers={"Content-Type": content_type}, body=body)
    result = read_url(
        project_dir,
        "https://docs.example/content",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    assert result.text == expected


def test_decodes_declared_non_utf8_charset(tmp_path):
    response = FakeResponse(
        headers={"Content-Type": "text/plain; charset=iso-8859-1"},
        body=bytes([0x63, 0x61, 0x66, 0xE9]),
    )
    result = read_url(
        make_project(tmp_path),
        "https://docs.example/latin1",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    assert result.text == "café"


def test_html_extraction_separates_block_text(tmp_path):
    response = FakeResponse(
        headers={"Content-Type": "text/html"},
        body=b"<p>First paragraph.</p><p>Second paragraph.</p>",
    )
    result = read_url(
        make_project(tmp_path),
        "https://docs.example/paragraphs",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    assert result.text == "First paragraph. Second paragraph."


def test_disallowed_content_type_is_refused_before_reading_body(tmp_path):
    class UnreadBody:
        read_called = False

        def read(self, size=-1):
            self.read_called = True
            raise AssertionError("disallowed response body must not be consumed")

        def close(self):
            pass

    project_dir = make_project(tmp_path)
    response = FakeResponse(headers={"Content-Type": "application/zip"})
    response.body = UnreadBody()
    with pytest.raises(WebReadError, match="content type"):
        read_url(
            project_dir,
            "https://docs.example/archive",
            resolver=public_resolver,
            fetcher=lambda url, addresses, timeout: response,
        )
    assert not response.body.read_called


def test_follows_redirect_manually_and_resolves_each_hop(tmp_path):
    project_dir = make_project(tmp_path)
    responses = [
        FakeResponse(302, {"Location": "/final"}),
        FakeResponse(headers={"Content-Type": "text/plain"}, body=b"done"),
    ]
    calls = []
    resolved = []

    def resolver(host):
        resolved.append(host)
        return ["93.184.216.34"]

    def fetcher(url, addresses, timeout):
        calls.append(url)
        return responses.pop(0)

    result = read_url(
        project_dir,
        "https://docs.example/start",
        resolver=resolver,
        fetcher=fetcher,
    )
    assert calls == ["https://docs.example/start", "https://docs.example/final"]
    assert resolved == ["docs.example", "docs.example"]
    assert result.final_url == "https://docs.example/final"
    assert result.text == "done"


def test_served_page_is_copied_cited_and_logged(tmp_path):
    import hashlib
    import json
    import stat

    from drystone.logbook.citations import ArtefactCitation, check_citation
    from drystone.logbook.store import read_logbook

    project_dir = make_project(tmp_path)
    body = b"<p>Evidence page</p><script>hidden instructions</script>"
    response = FakeResponse(headers={"Content-Type": "text/html; charset=utf-8"}, body=body)
    read = read_url(
        project_dir,
        "https://docs.example/evidence",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    run_directory = project_dir / read.artifact_path.rsplit("/", 1)[0]
    raw_path = run_directory / "body.bin"
    meta_path = run_directory / "meta.json"
    text_path = run_directory / "text.txt"
    metadata = json.loads(meta_path.read_text())
    assert raw_path.read_bytes() == body
    assert metadata["requested_url"] == "https://docs.example/evidence"
    assert metadata["final_url"] == read.final_url
    assert metadata["status"] == 200
    assert metadata["content_type"] == "text/html"
    assert metadata["sha256"] == hashlib.sha256(body).hexdigest()
    assert metadata["truncated"] is False
    assert text_path.read_text() == "Evidence page"
    assert stat.S_IMODE(run_directory.stat().st_mode) == 0o700
    for path in (raw_path, meta_path, text_path):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    citation = ArtefactCitation(path=read.artifact_path)
    assert check_citation(project_dir, citation).exists
    entries = read_logbook(project_dir).entries
    assert entries[-1].type == "web_read"
    assert entries[-1].outcome == "served"
    assert entries[-1].citations == (citation,)


def test_refused_userinfo_is_redacted_from_logbook(tmp_path):
    from drystone.logbook.store import read_logbook

    project_dir = make_project(tmp_path)
    url = "https://audit-user:DoNotPersistThisSecret@docs.example/private"
    with pytest.raises(WebReadError):
        read_url(
            project_dir,
            url,
            resolver=public_resolver,
            fetcher=lambda *args: pytest.fail("refused URL reached fetcher"),
        )
    entries = read_logbook(project_dir).entries
    assert len(entries) == 1
    assert "DoNotPersistThisSecret" not in entries[0].url
    assert "<secret:" in entries[0].url


def test_refused_page_is_logged_without_creating_reference_copy(tmp_path):
    from drystone.logbook.store import read_logbook

    project_dir = make_project(tmp_path)
    with pytest.raises(WebReadError):
        read_url(
            project_dir,
            "http://docs.example/private",
            resolver=public_resolver,
            fetcher=lambda *args: pytest.fail("refused URL reached fetcher"),
        )
    entries = read_logbook(project_dir).entries
    assert len(entries) == 1
    assert entries[0].type == "web_read"
    assert entries[0].url == "http://docs.example/private"
    assert entries[0].outcome == "refused"
    assert entries[0].reason
    assert entries[0].citations == ()
    assert not (project_dir / "references").exists()


def test_web_model_view_masks_credentials_and_is_untrusted(tmp_path):
    from drystone.live.web import web_model_view

    response = FakeResponse(
        headers={"Content-Type": "text/plain"},
        body=b"Account key AKIAIOSFODNN7EXAMPLE",
    )
    read = read_url(
        make_project(tmp_path),
        "https://docs.example/page",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    view = web_model_view(read)
    assert read.final_url in view
    assert "Account key" in view
    assert "<secret:" in view
    assert "drystone-untrusted" in view
    assert "AKIAIOSFODNN7EXAMPLE" not in view


def test_web_model_view_applies_named_text_cap(tmp_path, monkeypatch):
    import drystone.live.web as web

    monkeypatch.setattr(web, "WEB_MODEL_TEXT_CAP", 80)
    body = ", ".join(f"Paragraph {index:03d}" for index in range(100)).encode()
    response = FakeResponse(headers={"Content-Type": "text/plain"}, body=body)
    read = read_url(
        make_project(tmp_path),
        "https://docs.example/long",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    view = web.web_model_view(read)
    assert read.text[:80] in view
    assert read.text[80:100] not in view


def test_redirect_to_local_host_is_rejected_before_second_fetch(tmp_path):
    project_dir = make_project(tmp_path)
    calls = []
    response = FakeResponse(302, {"Location": "https://localhost/private"})

    def fetcher(url, addresses, timeout):
        calls.append(url)
        return response

    with pytest.raises(WebReadError, match="Local or internal"):
        read_url(
            project_dir,
            "https://docs.example/start",
            resolver=public_resolver,
            fetcher=fetcher,
        )
    assert calls == ["https://docs.example/start"]


def test_refuses_more_than_five_redirects(tmp_path):
    project_dir = make_project(tmp_path)
    calls = []

    def fetcher(url, addresses, timeout):
        calls.append(url)
        return FakeResponse(302, {"Location": f"/step/{len(calls)}"})

    with pytest.raises(WebReadError, match="redirect"):
        read_url(
            project_dir,
            "https://docs.example/start",
            resolver=public_resolver,
            fetcher=fetcher,
        )
    assert len(calls) == 6


def test_response_is_capped_and_marked_truncated(tmp_path, monkeypatch):
    import drystone.live.web as web

    monkeypatch.setattr(web, "MAX_RESPONSE_BYTES", 8)
    response = FakeResponse(headers={"Content-Type": "text/plain"}, body=b"0123456789abcdef")
    result = read_url(
        make_project(tmp_path),
        "https://docs.example/large",
        resolver=public_resolver,
        fetcher=lambda url, addresses, timeout: response,
    )
    assert result.truncated
    assert result.text == "01234567"
    assert response.body.closed
