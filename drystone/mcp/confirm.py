"""Fail-closed MCP elicitation for decisions reserved for the auditor."""

import hmac
import json
import math
import re
import secrets
import time
from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Literal, TypeVar

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit, ElicitationResult, _uses_input_required
from mcp.server.request_state import (
    InvalidRequestState,
    RequestStateBoundary,
    RequestStateCodec,
    RequestStateSecurity,
)
from mcp.shared.exceptions import MCPError
from mcp.types import CallToolResult, TextContent
from mcp_types import INVALID_PARAMS
from mcp_types.methods import is_input_required
from pydantic import BaseModel, Field, create_model

from drystone.mcp.i18n import engine_text
from drystone.privacy.gate import mask_for_model, model_gate
from drystone.privacy.redact import neutralize_untrusted

CONFIRMATION_REQUIRED = "requires auditor confirmation"
CONFIRMATION_DECLINED = "Declined by the auditor: nothing was executed or applied."
CONFIRMATION_CANCELLED = "Cancelled by the auditor: nothing was executed or applied."
CONFIRMATION_UNAUTHORIZED = (
    "Not authorized: the answer lacked the explicit accept decision, or the reference "
    "no longer matches the displayed action; nothing was executed or applied."
)
CONFIRMATION_TTL = 60 * 60

ReplyT = TypeVar("ReplyT", bound=BaseModel)
_REFERENCE_KEY = secrets.token_bytes(32)
_UNTRUSTED_MARKER = re.compile(r"drystone-untrusted", re.IGNORECASE)
_FIELD_LIMIT = 1024


@dataclass
class _ConfirmationCall:
    resolving: bool = False
    deadline: float | None = None

    @property
    def expired(self) -> bool:
        return self.resolving and self.deadline is not None and time.monotonic() >= self.deadline


_call = ContextVar[_ConfirmationCall | None]("drystone_confirmation", default=None)
_legacy_expiry = ContextVar[Callable[[], CallToolResult] | None](
    "drystone_legacy_confirmation_expiry", default=None
)


def confirmation_reference(*parts: str) -> str:
    """Bind a question to its snapshot without displaying raw or masked source data."""
    payload = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode()
    return hmac.digest(_REFERENCE_KEY, payload, "sha256")[:16].hex()


def _confirmation_text(text: str) -> str:
    masked = mask_for_model(neutralize_untrusted(text))
    one_line = " ".join(masked.splitlines()).replace("\t", " ")
    safe = _UNTRUSTED_MARKER.sub("[defused untrusted marker]", one_line)
    return safe if len(safe) <= _FIELD_LIMIT else safe[: _FIELD_LIMIT - 1] + "…"


def confirmation_value(text: str) -> str:
    """Render a masked, single-line value with quotes around it for the auditor."""
    return json.dumps(_confirmation_text(text), ensure_ascii=False)


def confirmation_block(source: str, text: str, *, reference: str, language: str = "en") -> str:
    """Render a plain field and bind the SDK's question to the full decision snapshot."""
    return (
        f"{_confirmation_text(source)}: {confirmation_value(text)}\n"
        f"{engine_text('reference', language)}: {_confirmation_text(reference)}"
    )


def ask_confirmation(message: str, schema: type[ReplyT]) -> Elicit[ReplyT]:
    call = _call.get()
    if call is not None:
        call.resolving = True
    model_gate(message)
    if call is not None and _legacy_expiry.get() is not None:
        call.deadline = time.monotonic() + CONFIRMATION_TTL
    return Elicit(message, schema)


def accepted_reply(result: ElicitationResult[ReplyT]) -> ReplyT | None:
    call = _call.get()
    if call is not None:
        if call.expired:
            # Abort before any tool effects, including the post-tool UI refresh.
            raise ToolError("Confirmation deadline elapsed")
        call.resolving = False
    return result.data if result.action == "accept" else None


def decision_form(
    name: str,
    base: type[BaseModel],
    language: str,
    *,
    expected_reference: str,
    config: dict | None = None,
    **fields: object,
) -> type[BaseModel]:
    """Add the explicit decision and the displayed reference to a dialog's schema.

    The decision defaults to decline and the reference is pre-filled with the reference
    shown in the dialog, so the auditor only chooses accept. A bare accept carries no
    decision, so it never authorizes the action.
    """
    return create_model(
        name,
        __base__=base,
        __config__=config,
        decision=(
            Literal["accept", "decline"],
            Field(default="decline", title=engine_text("closure.decision", language)),
        ),
        reference=(
            str,
            Field(default=expected_reference, title=engine_text("reference", language)),
        ),
        **fields,
    )


def explicitly_authorized(approval: BaseModel | None, expected_reference: str) -> bool:
    """Only an explicit accept of the displayed reference authorizes the action.

    The expected reference is recomputed from the current operation at authorization time.
    """
    reference = getattr(approval, "reference", None)
    return (
        approval is not None
        and approval.decision == "accept"  # type: ignore[attr-defined]
        and "decision" in approval.model_fields_set
        and isinstance(reference, str)
        and hmac.compare_digest(reference.encode(), expected_reference.encode())
    )


def non_acceptance_message(reply: ElicitationResult[ReplyT], *, language: str | None = None) -> str:
    """Report each non-accept outcome with its own message, after the SDK resolves the question.

    decline -> declined; cancel -> cancelled; no answer or unsupported action -> required.
    """
    if reply.action in {"decline", "cancel"}:
        key = (
            "review.confirmation.declined"
            if reply.action == "decline"
            else "review.confirmation.cancelled"
        )
        if language is not None:
            return engine_text(key, language)
        return CONFIRMATION_DECLINED if reply.action == "decline" else CONFIRMATION_CANCELLED
    if language is not None:
        return engine_text("review.confirmation.required", language)
    return CONFIRMATION_REQUIRED


def unauthorized_message(*, language: str | None = None) -> str:
    """Report an accept that lacks the explicit accept decision or the displayed reference."""
    if language is not None:
        return engine_text("review.confirmation.unauthorized", language)
    return CONFIRMATION_UNAUTHORIZED


def _text(message: str) -> CallToolResult:
    model_gate(message)
    return CallToolResult(content=[TextContent(type="text", text=message)])


def protect_confirmation(
    server: MCPServer,
    tool: str,
    *,
    stale: str | Callable[[], str] = CONFIRMATION_REQUIRED,
    language: Callable[[], str] | None = None,
    unavailable: str | Callable[[], str] | None = None,
    chained: bool = False,
) -> None:
    """Normalize wire failures from the SDK, which resolves input before the tool runs.

    `unavailable` explains why a client that cannot show the question got no answer.
    `chained` lets a follow-up question come after an accepted answer, such as a name
    mismatch asked after a reference choice; each question is still answered explicitly.
    """

    def required_text() -> str:
        if unavailable is not None:
            return unavailable() if callable(unavailable) else unavailable
        if language is None:
            return CONFIRMATION_REQUIRED
        return engine_text("review.confirmation.required", language())

    async def protect(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        params = ctx.params or {}
        if ctx.method != "tools/call" or params.get("name") != tool:
            return await call_next(ctx)
        call = _ConfirmationCall()
        token = _call.set(call)
        try:
            try:
                result = await call_next(ctx)
            except MCPError:
                if not call.resolving:
                    raise
                result = _text(required_text())
            expiry = _legacy_expiry.get()
            if expiry is not None and call.expired:
                return expiry()
            if call.resolving and isinstance(result, dict) and result.get("isError"):
                return _text(required_text())
            if call.resolving and params.get("requestState") and is_input_required(result):
                # One question only. The SDK won't consume an answer to a different
                # rendering; terminate rather than prompting again with newer data.
                answers = params.get("inputResponses") or {}
                accepted = any(answer.get("action") == "accept" for answer in answers.values())
                if chained and accepted:
                    # The follow-up is rendered from the accepted answer; the client answers it.
                    return result
                return _text(
                    (stale() if callable(stale) else stale) if accepted else CONFIRMATION_REQUIRED
                )
            return result
        finally:
            _call.reset(token)

    server.middleware.append(protect)


@dataclass(frozen=True)
class _ExpiryProbeCodec:
    """Expose authenticated, expired claims to a diagnostic SDK boundary only."""

    codec: RequestStateCodec
    ttl: float

    def unseal(self, token: str) -> bytes:
        claims = json.loads(self.codec.unseal(token))
        now = time.time()
        exp = claims.get("exp") if isinstance(claims, dict) else None
        if type(exp) not in (int, float) or not (math.isfinite(exp) and exp <= now):
            raise InvalidRequestState("not an expired state")
        # SDK 2.3 checks expiry *before* request, audience and principal binding.
        # Let the diagnostic boundary check those same bindings without dispatching
        # the request. The original boundary already rejected the original token.
        claims["exp"] = now + self.ttl
        return json.dumps(claims).encode()

    def seal(self, payload: bytes) -> str:
        raise InvalidRequestState("expiry probe cannot mint state")


def explain_confirmation_expiry(
    server: MCPServer, security: RequestStateSecurity, *, language: Callable[[], str]
) -> None:
    """Wrap the SDK boundary, which runs before ordinary tool middleware."""
    index, boundary = next(
        (i, mw) for i, mw in enumerate(server.middleware) if isinstance(mw, RequestStateBoundary)
    )
    probe = RequestStateBoundary(
        RequestStateSecurity(
            codec=_ExpiryProbeCodec(security.codec, security.ttl),
            ttl=security.ttl,
            bind_principal=security.bind_principal,
            audience=security.audience,
        ),
        default_audience=server.name,
    )

    def expired() -> CallToolResult:
        return _text(engine_text("confirmation.expired", language()))

    probe_passed: HandlerResult = {}

    async def checked(_ctx: ServerRequestContext) -> HandlerResult:
        # Never pass the probe context (or its plaintext) to a tool or resolver.
        return probe_passed

    async def explain(ctx: ServerRequestContext, call_next: CallNext) -> HandlerResult:
        params = ctx.params or {}
        if ctx.method != "tools/call":
            return await boundary(ctx, call_next)

        legacy = _legacy_expiry.set(None if _uses_input_required(ctx.protocol_version) else expired)
        dispatched = False

        async def dispatch(verified_ctx: ServerRequestContext) -> HandlerResult:
            nonlocal dispatched
            dispatched = True
            return await call_next(verified_ctx)

        try:
            return await boundary(ctx, dispatch)
        except MCPError as exc:
            if (
                dispatched
                or params.get("requestState") is None
                or exc.code != INVALID_PARAMS
                or exc.data != {"reason": "invalid_request_state"}
            ):
                raise
            try:
                if await probe(ctx, checked) is probe_passed:
                    return expired()
            except MCPError:
                pass
            # Keep invalid states as protocol errors, without restart advice.
            raise MCPError(exc.code, "Invalid confirmation state.", data=exc.data) from None
        finally:
            _legacy_expiry.reset(legacy)

    server.middleware[index] = explain
