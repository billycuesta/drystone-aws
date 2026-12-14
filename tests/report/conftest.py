"""Synthetic report blocks shared by the on-demand report tests."""

import pytest

PAYLOAD = '<script>alert("x")</script>" onmouseover="steal()'


def all_block_payloads(text: str = PAYLOAD) -> list[dict]:
    """One block of every closed type, with the same hostile text in every text slot."""
    return [
        {"type": "title", "text": text},
        {"type": "paragraph", "text": text},
        {
            "type": "table",
            "caption": text,
            "headers": [text, "Value"],
            "rows": [[text, "1"]],
        },
        {
            "type": "findings",
            "items": [{"title": text, "severity": "high", "status": "proposed", "text": text}],
        },
        {"type": "notice", "level": "warning", "text": text},
        {"type": "evidence", "items": [text]},
        {"type": "limits", "items": [text]},
        {"type": "item_comment", "text": text, "citations": [text]},
    ]


@pytest.fixture
def all_blocks() -> list[dict]:
    return all_block_payloads()
