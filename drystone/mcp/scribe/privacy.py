"""Shared privacy boundary for archived text and extractor input/output."""

import re

from drystone.logbook.citations import SnapshotCitation
from drystone.privacy.gate import PrivacyLeakError, mask_for_model, model_gate
from drystone.privacy.redact import neutralize_untrusted

SNAPSHOT_ALIAS = re.compile(r"\bsnapshot-(\d{8}T\d{12}Z(?:-\d+)?)(?![A-Za-z0-9-])")
_TOKEN = re.compile(
    r"\[\[evidence:(?P<snapshot>[A-Za-z0-9_.-]+)/(?P<key>[a-z0-9_/-]+)@"
    r"(?P<region>[a-z0-9-]+)\]\]"
)


def citation_token(citation: SnapshotCitation) -> str:
    return f"[[evidence:{citation.snapshot}/{citation.key}@{citation.region}]]"


def safe_snapshot_citation(snapshot: str, key: str, region: str) -> str | None:
    """Render a token only if each citation field is valid and safe."""
    try:
        citation = SnapshotCitation(snapshot=snapshot, key=key, region=region)
        for field in (citation.snapshot, citation.key, citation.region):
            model_gate(field)
        return citation_token(citation)
    except (ValueError, PrivacyLeakError):
        return None


def live_citation_token(path: str) -> str | None:
    """Render the server's live result reference, not arbitrary files under live/."""
    if not re.fullmatch(r"live/[A-Za-z0-9_-][A-Za-z0-9_.-]*/run\.json", path):
        return None
    token = f"[[file:{path}]]"
    try:
        model_gate(token)
    except (ValueError, PrivacyLeakError):
        return None
    return token


def snapshot_token_fields(token: str) -> dict[str, str] | None:
    if match := _TOKEN.fullmatch(token):
        return match.groupdict()
    return None


def safe_citation_token(token: str) -> str | None:
    """Keep the exact token only if all validated citation fields are safe."""
    if fields := snapshot_token_fields(token):
        return safe_snapshot_citation(**fields)
    return None


def hide_snapshot_account(text: str) -> str:
    """Compatibility entry point for context and citation validation; keep identifiers intact."""
    model_gate(text)
    return text


def safe_text(text: str) -> str:
    return mask_for_model(neutralize_untrusted(text), typed_credentials=False)
