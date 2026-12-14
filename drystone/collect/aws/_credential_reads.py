"""Private AWS read boundary: only projected markers may reach raw capture."""

import base64
import gzip
import logging
import re
from collections import Counter
from collections.abc import Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from email import policy
from email.parser import BytesParser
from enum import StrEnum
from io import BytesIO
from time import monotonic

from botocore.exceptions import ClientError
from botocore.history import get_global_history_recorder

from drystone.ai.safety import configuration_credentials
from drystone.collect.base import _build_entry
from drystone.collect.errors import classify_error
from drystone.collect.session import make_client
from drystone.core.evidence import CollectionStatus
from drystone.core.runlog import current_runlog

_READ_ERROR = "CredentialSourceUnreadable"
_IDENTIFIER = re.compile(r"[A-Za-z0-9_.$:/+=@-]{1,2048}")
_FIELD = re.compile(r"[A-Za-z0-9_.-]{1,1024}")
_ERROR_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,79}")
_MIME_HEADER = re.compile(rb"(?:content-type|mime-version|content-transfer-encoding):", re.I)
_MAX_BOOT_BYTES = 1024 * 1024
_MAX_SCAN_CHARS = 16 * 1024
_MIN_NAME_OVERLAP = 8
_QUIET = ContextVar("credential_read_in_progress", default=False)


class InvalidCredentialSource(ValueError):
    """The source could not be enumerated or inspected completely."""


class ReadLimit(StrEnum):
    """Fixed reason codes only; never archive the omitted name or value."""

    oversized_values = "oversized_values"
    reserved_parameter_names = "reserved_parameter_names"


def _partial_projection(found, limits):
    return {"coverage": "partial", "limits": dict(limits), "markers": found}


class _PrivateReadFilter(logging.Filter):
    def filter(self, record):
        return not _QUIET.get()


_FILTER = _PrivateReadFilter()


@contextmanager
def _private_sdk_read():
    # Botocore's parser logs unparsed HTTP headers and bodies *before* after-call hooks.
    # Suppress SDK wire diagnostics for this execution context, not other workers.
    for name in (
        "botocore.parsers",
        "botocore.endpoint",
        "botocore.client",
        "botocore.httpsession",
        "botocore.retryhandler",
        "botocore.retries.standard",
        "botocore.retries.adaptive",
        "botocore.auth",
        "urllib3.connectionpool",
    ):
        logging.getLogger(name).addFilter(_FILTER)
    # The SDK's optional global history stream sees raw bodies independently of logging.
    if get_global_history_recorder()._enabled:
        raise InvalidCredentialSource
    token = _QUIET.set(True)
    try:
        yield
    finally:
        _QUIET.reset(token)


def mapping(value):
    if not isinstance(value, Mapping):
        raise InvalidCredentialSource
    return value


def rows(page, member, *, optional=False):
    result = page.get(member, [] if optional else None)
    if not isinstance(result, list):
        raise InvalidCredentialSource
    return result


def identifier(value):
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise InvalidCredentialSource
    return value


def distinct(value, seen):
    if value in seen:
        raise InvalidCredentialSource
    seen.add(value)
    return value


def _echoes_credential(name, value, records):
    size = _MIN_NAME_OVERLAP
    windows = {name[i : i + size] for i in range(len(name) - size + 1)}
    for record in records:
        start, end = record.position, record.position + record.length
        if record.length < size:
            if value[start:end] in name:
                return True
        elif any(value[i : i + size] in windows for i in range(start, end - size + 1)):
            return True
    return False


def markers(resource, field, value, *, path=None, hint_field=None, script=False):
    if not isinstance(value, str):
        raise InvalidCredentialSource
    if len(value) > _MAX_SCAN_CHARS:
        return [ReadLimit.oversized_values]
    # Retain only well-formed identifiers that neither look like credentials nor
    # echo a matched fragment of eight or more characters (or a whole short match).
    records = configuration_credentials(value, hint_field or "", script=script)
    if not records:
        return []
    location = {}
    for key, name, pattern in (("resource", resource, _IDENTIFIER), ("field", field, _FIELD)):
        if (
            isinstance(name, str)
            and pattern.fullmatch(name)
            and not configuration_credentials(name, location=True)
            and not _echoes_credential(name, value, records)
        ):
            location[key] = name
    if path:
        location["path"] = path
    return [{"kind": r.kind, "length": r.length, "location": location} for r in records]


def boot_markers(resource, encoded):
    if not isinstance(encoded, str):
        raise InvalidCredentialSource
    # EC2 returns base64. Cloud-init can also wrap its user data in gzip or MIME.
    data = base64.b64decode(encoded, validate=True)
    if data.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
            data = stream.read(_MAX_BOOT_BYTES + 1)
    if len(data) > _MAX_BOOT_BYTES:
        return [ReadLimit.oversized_values]
    if b"\x00" in data:
        raise InvalidCredentialSource
    if not _MIME_HEADER.match(data):
        return markers(resource, "UserData", data.decode("utf-8"), script=True)

    found = []
    message = BytesParser(policy=policy.default).parsebytes(data)
    for i, part in enumerate(message.walk()):
        if part.defects:
            raise InvalidCredentialSource
        if part.get_content_maintype() == "multipart" and part.is_multipart():
            continue
        if part.get_content_maintype() != "text" or part.get(
            "Content-Transfer-Encoding", "7bit"
        ).lower() not in {"7bit", "8bit", "base64", "quoted-printable"}:
            raise InvalidCredentialSource
        payload = part.get_payload(decode=True)
        if part.defects or not isinstance(payload, bytes) or b"\x00" in payload:
            raise InvalidCredentialSource
        text = payload.decode(part.get_content_charset() or "utf-8")
        found.extend(markers(resource, "UserData", text, path=f"mime[{i}]", script=True))
    return found


class CredentialRead:
    def __init__(self, ctx, service, region):
        self.ctx, self.service, self.region = ctx, service, region
        # No raw SDK callback: only this reader may hand any response to capture.
        self.client = make_client(ctx.session, service, region, ctx.partition)
        self.markers = []
        self.limits = Counter()

    def call(self, operation, request, project, **params):
        """Project before recording; navigation state returned by project is never archived."""
        start = self.ctx.clock()
        tick = monotonic()
        try:
            with _private_sdk_read():
                page = mapping(request(**params))
                if "Error" in page:
                    raise InvalidCredentialSource
                navigation, found = project(page)
        except Exception:  # noqa: BLE001 - catch parser/SDK failures without disclosing their text
            self._record(operation, start, tick, error=True)
            raise
        limits = Counter(item.value for item in found if isinstance(item, ReadLimit))
        found = [item for item in found if not isinstance(item, ReadLimit)]
        response = _partial_projection(found, limits) if limits else {"markers": found}
        self._record(operation, start, tick, response=response)
        self.markers.extend(found)
        self.limits.update(limits)
        return navigation

    def _record(self, operation, start, tick, *, response=None, error=False):
        if self.ctx.raw_recorder is not None:
            self.ctx.raw_recorder.capture(
                service=self.service,
                operation=operation,
                region=self.region,
                client_region=self.client.meta.region_name,
                endpoint_url=self.client.meta.endpoint_url,
                params={},
                started_at=start,
                finished_at=self.ctx.clock(),
                http_status=None,
                response_metadata={},
                response=response,
                error={"code": _READ_ERROR} if error else None,
            )
        current_runlog().aws_call(
            service=self.service,
            region=self.region,
            action=operation,
            status="error" if error else "collected",
            error_code=_READ_ERROR if error else None,
            duration_ms=max(0, int((monotonic() - tick) * 1000)),
        )

    def pages(self, operation, request, project, token_in, token_out=None, **params):
        """Read and validate a cursor before marking its page successful."""
        seen = set()
        token_out = token_out or token_in

        def project_page(page):
            token = None
            if token_out in page:
                token = page[token_out]
                if not isinstance(token, str) or not token:
                    raise InvalidCredentialSource
                distinct(token, seen)
            navigation, found = project(page)
            return (token, navigation), found

        while True:
            token, navigation = self.call(operation, request, project_page, **params)
            yield navigation
            if token is None:
                break
            params[token_in] = token


def _failure_status(exc):
    try:
        return classify_error(exc)
    except (AttributeError, TypeError):
        # A malformed AWS error envelope must not escape to generic collector logging.
        return CollectionStatus.error


def _failure_code(exc):
    """The AWS error code only; never the message, and a fixed code otherwise."""
    if isinstance(exc, ClientError):
        code = exc.response.get("Error", {}).get("Code")
        if isinstance(code, str) and _ERROR_CODE.fullmatch(code):
            return code
    return _READ_ERROR


def collect_source(ctx, *, region, key, actions, scan):
    try:
        reader = CredentialRead(ctx, actions[0].split(":", 1)[0], region)
        scan(reader)
    except Exception as exc:  # noqa: BLE001 - do not serialize or log SDK exception text
        # EvidenceEntry requires a message for error statuses; it is the code, never SDK text.
        code = _failure_code(exc)
        return _build_entry(
            ctx,
            key=key,
            region=region,
            status=_failure_status(exc),
            data=None,
            api_calls=actions,
            code=code,
            message=code,
        )
    return _build_entry(
        ctx,
        key=key,
        region=region,
        status=CollectionStatus.collected,
        data=_partial_projection(reader.markers, reader.limits)
        if reader.limits
        else reader.markers,
        api_calls=actions,
    )
