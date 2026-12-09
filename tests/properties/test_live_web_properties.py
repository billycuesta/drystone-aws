import ipaddress
import string
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote, quote_plus

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from drystone.live.web import WebReadError, read_url
from drystone.project.models import ProjectModel
from drystone.project.store import create_project


def _make_project(root: Path) -> Path:
    return create_project(
        ProjectModel(
            slug="property-client",
            name="Property Client Audit",
            account_id="123456789012",
            partition="aws",
            profile="audit",
            framework="none",
            created_at=datetime(2025, 1, 1, tzinfo=UTC),
            last_opened_at=datetime(2025, 1, 1, tzinfo=UTC),
        ),
        base=root / "projects",
    )


_INTERNAL_V4 = st.ip_addresses(v=4).filter(lambda address: not address.is_global)
_INTERNAL_V6 = st.ip_addresses(v=6).filter(lambda address: not address.is_global)
_MAPPED_INTERNAL_V6 = _INTERNAL_V4.map(lambda address: ipaddress.IPv6Address(f"::ffff:{address}"))
_INTERNAL_ADDRESSES = st.one_of(_INTERNAL_V4, _INTERNAL_V6, _MAPPED_INTERNAL_V6)


@settings(max_examples=40)
@given(address=_INTERNAL_ADDRESSES)
def test_property_internal_ipv4_ipv6_and_mapped_addresses_are_refused(address):
    with tempfile.TemporaryDirectory(prefix="t6-web-ip-property-") as directory:
        root = Path(directory)
        project_dir = _make_project(root)
        fetch_calls = []

        def fetcher(url, addresses, timeout):
            fetch_calls.append(url)
            raise AssertionError("internal resolution must be refused before fetch")

        with pytest.raises(WebReadError):
            read_url(
                project_dir,
                "https://docs.example/guide",
                resolver=lambda host: [str(address)],
                fetcher=fetcher,
            )
        assert fetch_calls == []


@settings(max_examples=40)
@given(
    words=st.tuples(
        st.text(alphabet=string.ascii_letters + string.digits, min_size=2, max_size=8),
        st.text(alphabet=string.ascii_letters + string.digits, min_size=2, max_size=8),
    ),
    encoding=st.sampled_from(
        [
            "percent",
            "plus",
            "repeated_plus",
            "double",
            "hyphen",
            "underscore",
            "dot",
            "removed",
        ]
    ),
    location=st.sampled_from(["host", "path", "query"]),
)
def test_property_encoded_identifier_forms_are_refused(words, encoding, location):
    identifier = f"{words[0]} {words[1]}"
    if encoding == "percent":
        encoded = quote(identifier, safe="")
    elif encoding == "plus":
        encoded = quote_plus(identifier, safe="")
    elif encoding == "repeated_plus":
        encoded = quote(quote(quote_plus(identifier, safe=""), safe=""), safe="")
    elif encoding == "double":
        encoded = quote(quote(identifier, safe=""), safe="")
    elif encoding == "hyphen":
        encoded = identifier.replace(" ", "-")
    elif encoding == "underscore":
        encoded = identifier.replace(" ", "_")
    elif encoding == "dot":
        encoded = identifier.replace(" ", ".")
    else:
        encoded = identifier.replace(" ", "")

    if encoding in {"plus", "repeated_plus"}:
        location = "query"
    if location == "host":
        url = f"https://{encoded}.docs.example/guide"
    elif location == "path":
        url = f"https://docs.example/{encoded}"
    else:
        url = f"https://docs.example/?search={encoded}"

    with tempfile.TemporaryDirectory(prefix="t6-web-id-property-") as directory:
        root = Path(directory)
        project_dir = _make_project(root)
        resolver_calls = []
        fetch_calls = []

        def resolver(host):
            resolver_calls.append(host)
            return ["93.184.216.34"]

        def fetcher(request_url, addresses, timeout):
            fetch_calls.append(request_url)
            raise AssertionError("identifier-bearing URL must be refused before fetch")

        with pytest.raises(WebReadError):
            read_url(
                project_dir,
                url,
                extra_identifiers=(identifier.upper(),),
                resolver=resolver,
                fetcher=fetcher,
            )
        assert resolver_calls == []
        assert fetch_calls == []
