"""Exercise candidate URL refusals through MCP without invoking Archify."""

import pytest

from drystone.logbook.store import read_logbook
from tests.mcp.test_diagram_tools import _call
from tests.mcp.test_diagram_tools import capture_renderer as capture_renderer
from tests.mcp.test_diagram_tools import network as network


@pytest.mark.parametrize(
    ("path", "value", "element"),
    [
        (("components", 0, "label"), "Read https://example.invalid", "components[0]"),
        (("components", 0, "sublabel"), "//example.invalid/icon.svg", "components[0]"),
        (("components", 0, "unknown"), {"array": [0, {"text": "file:/diagram"}]}, "components[0]"),
        (("components", 0, "data:text/plain,key"), "ordinary value", "components[0]"),
        (("components", 0, "citations"), ["http:example.invalid"], "components[0]"),
        (("components", 0, "marking"), "javascript:", "components[0]"),
        (("cards",), [{"items": ["Open CuStOm+app:note"]}], "cards[0]"),
        (("meta", "title"), "&#x2f;&#x2f;example.invalid", "meta"),
        (("meta", "title"), "hT\ntPs&#58;example.invalid", "meta"),
        (("meta", "title"), "Protocol\nhttps:", "meta"),
        (("ftp://example.invalid",), {"text": "ordinary value"}, "candidate field [6]"),
    ],
)
def test_candidate_refuses_urls_anywhere(network, capture_renderer, path, value, element):
    _, directory, candidate, _ = network
    parent = candidate
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = value
    before = read_logbook(directory).entries

    result = _call(network)

    assert f"- {element}: " in result
    assert "URL schemes and protocol-relative references are not allowed" in result
    assert "example.invalid" not in result
    assert not capture_renderer
    assert not (directory / "diagrams").exists()
    assert read_logbook(directory).entries == before


def test_plain_colons_and_slashes_and_formerly_denied_keys_are_allowed(network, capture_renderer):
    _, directory, candidate, _ = network
    candidate["meta"]["title"] = "Networks: 192.0.2.0/24 and fd12:3456::/32"
    candidate["meta"]["examples"] = {
        "brand": "Plain label",
        "sources": ["arn:aws:s3:::example-bucket", "arn:aws:iam::111122223333:role/example"],
        "report": "reports/overview.svg",
    }

    assert _call(network).startswith("Diagram created:")
    assert len(capture_renderer) == 1
    assert len(list((directory / "diagrams").glob("*.html"))) == 1
