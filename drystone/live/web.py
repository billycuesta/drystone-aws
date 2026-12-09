"""Safe retrieval of concrete web pages for live audit evidence."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import BinaryIO
from urllib.parse import SplitResult, unquote, unquote_plus, urljoin, urlsplit, urlunsplit
from uuid import uuid4

from drystone.ai.safety import credential_gate, mask_credentials, untrusted_block
from drystone.core.files import atomic_write_text
from drystone.logbook.citations import ArtefactCitation
from drystone.logbook.store import append
from drystone.project.store import load_context, load_project

WEB_TIMEOUT_SECONDS = 20
WEB_TOTAL_TIMEOUT_SECONDS = 30
MAX_REDIRECTS = 5
URL_DECODE_MAX_ROUNDS = 3
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
WEB_MODEL_TEXT_CAP = 100_000
ALLOWED_CONTENT_TYPES = frozenset(
    {"text/html", "text/plain", "application/json", "application/xml", "text/xml"}
)
_BLOCK_ELEMENTS = frozenset(
    {
        "address",
        "article",
        "blockquote",
        "br",
        "dd",
        "div",
        "dl",
        "dt",
        "fieldset",
        "figcaption",
        "figure",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "header",
        "hr",
        "li",
        "main",
        "nav",
        "ol",
        "p",
        "pre",
        "section",
        "table",
        "tbody",
        "td",
        "tfoot",
        "th",
        "thead",
        "tr",
        "ul",
    }
)
_DOMAIN = re.compile(
    r"(?i)(?<![a-z0-9.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?![a-z0-9.-])"
)
Resolver = Callable[[str], Iterable[str]]
Fetcher = Callable[[str, tuple[str, ...], float], "FetchResponse"]


@dataclass
class FetchResponse:
    """One HTTP response; body remains unread until its content type is approved."""

    status: int
    headers: object
    body: bytes | BinaryIO
    closer: Callable[[], None] | None = None

    def close(self) -> None:
        close = getattr(self.body, "close", None)
        if close is not None:
            close()
        if self.closer is not None:
            self.closer()


@dataclass(frozen=True)
class WebRead:
    requested_url: str
    final_url: str
    fetched_at: str
    status: int
    content_type: str
    sha256: str
    truncated: bool
    text: str
    raw_body: bytes = field(repr=False)
    artifact_path: str | None = None


class _UrlEncodingLimitError(ValueError):
    pass


class WebReadError(ValueError):
    """A requested page was refused or could not be safely retrieved."""

    def __init__(self, reason: str, *, url: str):
        super().__init__(reason)
        self.reason = reason
        self.url = url


def project_identifiers(project_dir: Path) -> tuple[str, ...]:
    """Collect project, client, contact-name, and client-domain identifiers."""
    project_dir = Path(project_dir)
    project = load_project(project_dir.name, base=project_dir.parent)
    context = load_context(project_dir.name, base=project_dir.parent)
    identifiers = {project.account_id, project.name}
    client = context.client
    if client.name:
        identifiers.add(client.name)
    for value in client.model_dump().values():
        if isinstance(value, str):
            identifiers.update(match.group(0).rstrip(".") for match in _DOMAIN.finditer(value))
    for contact in context.contacts or ():
        if contact.name:
            identifiers.add(contact.name)
        if contact.email and "@" in contact.email:
            identifiers.add(contact.email.rsplit("@", 1)[1].casefold())
    return tuple(sorted(value for value in identifiers if value))


def _resolve_host(host: str) -> tuple[str, ...]:
    """Resolve a host to address strings; callers may inject a hermetic resolver."""
    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebReadError("DNS resolution failed", url=f"https://{host}") from exc
    return tuple(dict.fromkeys(record[4][0] for record in records))


def _decode_repeated(value: str, *, form_query: bool = False) -> tuple[str, bool]:
    decode = unquote_plus if form_query else unquote
    for _ in range(URL_DECODE_MAX_ROUNDS):
        decoded = decode(value)
        if decoded == value:
            return value, True
        value = decoded
    return value, decode(value) == value


def _identifier_forms(identifier: str) -> frozenset[str]:
    normalized, _stable = _decode_repeated(identifier)
    normalized = normalized.casefold()
    forms = {normalized}
    if " " in normalized:
        forms.update(normalized.replace(" ", separator) for separator in "-_.")
        forms.add(normalized.replace(" ", ""))
    return frozenset(form for form in forms if len(form) >= 4)


def _contains_identifier(parts: SplitResult, identifiers: Iterable[str]) -> bool:
    raw_values = (
        (parts.netloc, False),
        (parts.hostname or "", False),
        (parts.path, False),
        (parts.query, True),
    )
    values = []
    for raw_value, form_query in raw_values:
        decoded, stable = _decode_repeated(raw_value, form_query=form_query)
        if not stable:
            raise _UrlEncodingLimitError("URL component remains encoded past the decode limit")
        values.append(decoded.casefold())
    forms = set().union(*(_identifier_forms(identifier) for identifier in identifiers))
    return any(form in value for form in forms for value in values)


def _is_public_address(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return address.is_global and not (
        address.is_loopback
        or address.is_private
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


def _validate_url_static(url: str, identifiers: Iterable[str]) -> tuple[SplitResult, str]:
    try:
        parts = urlsplit(url)
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise WebReadError("Malformed URL authority", url=url) from exc
    if parts.scheme.casefold() != "https":
        raise WebReadError("Only https URLs are allowed", url=url)
    if not host:
        raise WebReadError("URL must include a host", url=url)
    if parts.username is not None or parts.password is not None:
        raise WebReadError("URL user information is not allowed", url=url)
    if port not in (None, 443):
        raise WebReadError("Only the default HTTPS port or port 443 is allowed", url=url)
    normalized_host = host.casefold().rstrip(".")
    if normalized_host == "localhost" or any(
        normalized_host == suffix or normalized_host.endswith(f".{suffix}")
        for suffix in ("local", "internal", "localhost")
    ):
        raise WebReadError("Local or internal hostnames are not allowed", url=url)
    try:
        contains_identifier = _contains_identifier(parts, identifiers)
    except _UrlEncodingLimitError as exc:
        raise WebReadError("URL encoding exceeds the decode limit", url=url) from exc
    if contains_identifier:
        raise WebReadError("URL contains a project identifier", url=url)
    try:
        ipaddress.ip_address(normalized_host)
    except ValueError:
        pass
    else:
        raise WebReadError("IP-literal hosts are not allowed", url=url)
    return parts, normalized_host


def _validate_url(
    url: str, identifiers: Iterable[str], resolver: Resolver
) -> tuple[SplitResult, tuple[str, ...]]:
    parts, normalized_host = _validate_url_static(url, identifiers)
    try:
        addresses = tuple(resolver(normalized_host))
    except WebReadError:
        raise
    except Exception as exc:
        raise WebReadError("DNS resolution failed", url=url) from exc
    if not addresses:
        raise WebReadError("Host did not resolve to any addresses", url=url)
    if any(not _is_public_address(address) for address in addresses):
        raise WebReadError("Host resolves to a non-public address", url=url)
    return parts, addresses


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connect to an already-vetted address while retaining hostname TLS checks."""

    def __init__(self, host: str, addresses: tuple[str, ...], timeout: float):
        super().__init__(host, 443, timeout=timeout, context=ssl.create_default_context())
        self._approved_addresses = addresses

    def connect(self) -> None:
        failures: list[OSError] = []
        for address in self._approved_addresses:
            try:
                sock = socket.create_connection((address, self.port), timeout=self.timeout)
                self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
                return
            except OSError as exc:
                failures.append(exc)
        if failures:
            raise failures[-1]
        raise OSError("no approved destination addresses")


def _fetch_once(url: str, addresses: tuple[str, ...], timeout: float) -> FetchResponse:
    parts = urlsplit(url)
    host = parts.hostname
    if host is None:
        raise OSError("URL has no host")
    connection = _PinnedHTTPSConnection(host, addresses, timeout)
    target = urlunsplit(("", "", parts.path or "/", parts.query, ""))
    try:
        connection.request(
            "GET",
            target,
            headers={"User-Agent": "Drystone", "Accept": ", ".join(sorted(ALLOWED_CONTENT_TYPES))},
        )
        response = connection.getresponse()
        return FetchResponse(
            status=response.status,
            headers=response.headers,
            body=response,
            closer=connection.close,
        )
    except BaseException:
        connection.close()
        raise


class _ReadableHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._ignored: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.casefold()
        if tag in {"script", "style"}:
            self._ignored.append(tag)
        elif tag in _BLOCK_ELEMENTS and not self._ignored:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        tag = tag.casefold()
        if tag in {"script", "style"} and tag in self._ignored:
            self._ignored.remove(tag)
        elif tag in _BLOCK_ELEMENTS and not self._ignored:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self._ignored:
            self.parts.append(data)


def _response_header(response: FetchResponse, name: str) -> str | None:
    headers = response.headers
    if hasattr(headers, "get"):
        value = headers.get(name)
        if value is not None:
            return str(value)
    if hasattr(headers, "items"):
        for key, value in headers.items():
            if str(key).casefold() == name.casefold():
                return str(value)
    return None


def _read_limited(response: FetchResponse) -> tuple[bytes, bool]:
    if isinstance(response.body, bytes):
        data = response.body[: MAX_RESPONSE_BYTES + 1]
    else:
        data = response.body.read(MAX_RESPONSE_BYTES + 1)
    truncated = len(data) > MAX_RESPONSE_BYTES
    return data[:MAX_RESPONSE_BYTES], truncated


def _close_response(response: FetchResponse, url: str) -> None:
    try:
        response.close()
    except (TimeoutError, http.client.HTTPException) as exc:
        raise WebReadError("Page response read failed", url=url) from exc


def _decode_body(body: bytes, content_type_header: str) -> str:
    charset_match = re.search(
        r"(?i)(?:^|;)\s*charset\s*=\s*[\"']?([^;\"'\s]+)", content_type_header
    )
    charset = charset_match.group(1) if charset_match else "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def _extract_text(content: str) -> str:
    parser = _ReadableHTMLParser()
    parser.feed(content)
    parser.close()
    return " ".join("".join(parser.parts).split())


def _fetch_page(
    url: str,
    identifiers: Iterable[str],
    *,
    resolver: Resolver,
    fetcher: Fetcher,
    timeout: float,
) -> tuple[str, int, str, bytes, bool, str]:
    current_url = url
    deadline = time.monotonic() + WEB_TOTAL_TIMEOUT_SECONDS
    for redirect_count in range(MAX_REDIRECTS + 1):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WebReadError("Total page read time limit exceeded", url=current_url)
        _parts, addresses = _validate_url(current_url, identifiers, resolver)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise WebReadError("Total page read time limit exceeded", url=current_url)
        try:
            response = fetcher(current_url, addresses, min(timeout, remaining))
        except WebReadError:
            raise
        except (TimeoutError, http.client.HTTPException) as exc:
            raise WebReadError("Page request timed out or failed", url=current_url) from exc
        except Exception as exc:
            raise WebReadError("Page request failed", url=current_url) from exc
        try:
            location = _response_header(response, "location")
        except (TimeoutError, http.client.HTTPException) as exc:
            _close_response(response, current_url)
            raise WebReadError("Page response read failed", url=current_url) from exc
        if response.status in {301, 302, 303, 307, 308}:
            _close_response(response, current_url)
            if not location:
                raise WebReadError("Redirect response has no Location header", url=current_url)
            if redirect_count >= MAX_REDIRECTS:
                raise WebReadError("Too many redirects", url=current_url)
            current_url = urljoin(current_url, location)
            continue
        if not 200 <= response.status < 300:
            _close_response(response, current_url)
            raise WebReadError(f"HTTP response status {response.status}", url=current_url)
        try:
            content_type_header = _response_header(response, "content-type") or ""
        except (TimeoutError, http.client.HTTPException) as exc:
            _close_response(response, current_url)
            raise WebReadError("Page response read failed", url=current_url) from exc
        content_type = content_type_header.split(";", 1)[0].strip().casefold()
        if content_type not in ALLOWED_CONTENT_TYPES:
            _close_response(response, current_url)
            raise WebReadError("Response content type is not allowed", url=current_url)
        try:
            body, truncated = _read_limited(response)
        except (TimeoutError, http.client.HTTPException) as exc:
            raise WebReadError("Page response read failed", url=current_url) from exc
        finally:
            _close_response(response, current_url)
        if time.monotonic() >= deadline:
            raise WebReadError("Total page read time limit exceeded", url=current_url)
        decoded = _decode_body(body, content_type_header)
        text = _extract_text(decoded)
        return (
            current_url,
            response.status,
            content_type,
            body,
            truncated,
            text,
        )
    raise WebReadError("Too many redirects", url=current_url)


def _secure_directory(path: Path) -> None:
    if path.is_symlink():
        raise OSError("refusing symlink in references directory")
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not path.is_dir():
        raise OSError("references path is not a directory")
    os.chmod(path, 0o700)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    temporary = path.parent / f".{path.name}.{uuid4().hex}.tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _write_reference_copy(
    project_dir: Path,
    run_id: str,
    *,
    requested_url: str,
    final_url: str,
    fetched_at: str,
    status: int,
    content_type: str,
    body: bytes,
    truncated: bool,
    text: str,
) -> str:
    references = project_dir / "references"
    _secure_directory(references)
    staging = references / f".tmp-{run_id}-{uuid4().hex}"
    final = references / run_id
    staging.mkdir(mode=0o700)
    os.chmod(staging, 0o700)
    metadata = {
        "requested_url": requested_url,
        "final_url": final_url,
        "fetched_at": fetched_at,
        "status": status,
        "content_type": content_type,
        "sha256": hashlib.sha256(body).hexdigest(),
        "truncated": truncated,
    }
    try:
        _atomic_write_bytes(staging / "body.bin", body)
        atomic_write_text(
            staging / "meta.json",
            json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
            mode=0o600,
        )
        atomic_write_text(staging / "text.txt", text, mode=0o600)
        os.rename(staging, final)
        directory_fd = os.open(references, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return f"references/{run_id}/meta.json"


def _append_web_read(
    project_dir: Path,
    *,
    url: str,
    final_url: str | None,
    outcome: str,
    reason: str | None,
    citation: ArtefactCitation | None = None,
) -> None:
    safe_url, _ = mask_credentials(url)
    safe_final_url = mask_credentials(final_url)[0] if final_url is not None else None
    append(
        project_dir,
        {
            "type": "web_read",
            "url": safe_url,
            "final_url": safe_final_url,
            "outcome": outcome,
            "reason": reason,
            "citations": (citation,) if citation is not None else (),
        },
    )


def check_url(
    project_dir: Path,
    url: str,
    *,
    extra_identifiers: Iterable[str] = (),
) -> None:
    """Validate URL syntax and identifiers without DNS resolution or fetching."""
    project_dir = Path(project_dir)
    try:
        identifiers = (*project_identifiers(project_dir), *tuple(extra_identifiers))
    except Exception as exc:
        raise WebReadError("Could not load project identifiers", url=url) from exc
    _validate_url_static(url, identifiers)


def read_url(
    project_dir: Path,
    url: str,
    *,
    extra_identifiers: Iterable[str] = (),
    resolver: Resolver = _resolve_host,
    fetcher: Fetcher | None = None,
    timeout: float = WEB_TIMEOUT_SECONDS,
) -> WebRead:
    """Read one URL, preserve a citable copy, and log served or refused outcomes."""
    project_dir = Path(project_dir)
    try:
        try:
            identifiers = (*project_identifiers(project_dir), *tuple(extra_identifiers))
        except Exception as exc:
            raise WebReadError("Could not load project identifiers", url=url) from exc
        final_url, status, content_type, body, truncated, text = _fetch_page(
            url,
            identifiers,
            resolver=resolver,
            fetcher=fetcher if fetcher is not None else _fetch_once,
            timeout=timeout,
        )
        fetched_at = datetime.now(UTC).isoformat()
        run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ") + "-" + uuid4().hex
        artifact_path = _write_reference_copy(
            project_dir,
            run_id,
            requested_url=url,
            final_url=final_url,
            fetched_at=fetched_at,
            status=status,
            content_type=content_type,
            body=body,
            truncated=truncated,
            text=text,
        )
    except WebReadError as exc:
        _append_web_read(
            project_dir,
            url=url,
            final_url=None,
            outcome="refused",
            reason=exc.reason,
        )
        raise
    except OSError as exc:
        error = WebReadError("Could not preserve page copy", url=url)
        _append_web_read(
            project_dir,
            url=url,
            final_url=None,
            outcome="refused",
            reason=error.reason,
        )
        raise error from exc
    read = WebRead(
        requested_url=url,
        final_url=final_url,
        fetched_at=fetched_at,
        status=status,
        content_type=content_type,
        sha256=hashlib.sha256(body).hexdigest(),
        truncated=truncated,
        text=text,
        raw_body=body,
        artifact_path=artifact_path,
    )
    citation = ArtefactCitation(path=artifact_path)
    _append_web_read(
        project_dir,
        url=url,
        final_url=final_url,
        outcome="served",
        reason=None,
        citation=citation,
    )
    return read


def web_model_view(read: WebRead) -> str:
    """Make bounded, credential-safe, untrusted page text for the model."""
    final_url, _ = mask_credentials(read.final_url)
    text, _ = mask_credentials(read.text)
    bounded = text[:WEB_MODEL_TEXT_CAP]
    marker = bounded.rfind("<secret:")
    if marker >= 0 and ">" not in bounded[marker:]:
        bounded = bounded[:marker]
    content = f"Final URL: {final_url}\nExtracted text:\n{bounded}"
    credential_gate(content)
    return untrusted_block("web page", content)
