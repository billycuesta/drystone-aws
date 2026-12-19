"""Exercise offline CSP publication through MCP and a synthetic Archify CLI."""

import base64
import hashlib
import re

import pytest

from drystone.diagrams import archify
from tests.mcp.test_diagram_tools import _call, network  # noqa: F401

_HEAD = b'<!doctype html><html lang="en"><head><meta charset="UTF-8">'
_THEME = b"\r\nwindow.theme = 'light';\r\n"
_VIEWER = "\nwindow.viewer = 'résumé &amp;';\n".encode()
_DATA = b'{"title":"Synthetic diagram"}'
_TEMPLATE = (
    _HEAD
    + b"<script>"
    + _THEME
    + b"</script></head><body><script>"
    + _VIEWER
    + b"</script></body></html>"
)
_DOCUMENT = _TEMPLATE.replace(
    b"<body>",
    b'<body><script type="application/json" id="archify-i18n-data">' + _DATA + b"</script>",
)
_INJECTED = b"window.unapproved = true;"


def _hash(source):
    return "'sha256-" + base64.b64encode(hashlib.sha256(source).digest()).decode() + "'"


@pytest.fixture
def fake_cli(monkeypatch, tmp_path):
    cli = tmp_path / "archify" / "bin" / "archify.mjs"
    template = cli.parent.parent / "assets" / "template.html"
    cli.parent.mkdir(parents=True)
    template.parent.mkdir()
    cli.touch()
    template.write_bytes(_TEMPLATE)
    monkeypatch.setenv("DRYSTONE_ARCHIFY", str(cli))
    monkeypatch.setattr(archify.shutil, "which", lambda _: "node")

    def set_document(document):
        class Process:
            returncode = 0

            def __init__(self, args, *, cwd, **kwargs):
                assert args[1:4] == [str(cli), "finalize", "architecture"]
                (cwd / "diagram.html").write_bytes(document)

            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def communicate(self, **kwargs):
                return b'{"ok":true,"browserCheck":{"ran":true}}', None

        monkeypatch.setattr(archify.subprocess, "Popen", Process)

    return set_document


def test_published_policy_allows_only_rendered_hashes(network, fake_cli):  # noqa: F811
    _, directory, _, _ = network
    fake_cli(_DOCUMENT)
    assert _call(network).startswith("Diagram created:")
    (artifact,) = (directory / "diagrams").glob("*.html")
    published = artifact.read_bytes()
    tampered = published.replace(b"</body>", b"<script>" + _INJECTED + b"</script></body>")
    artifact.write_bytes(tampered)
    assert tampered != published
    policy = re.search(rb'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', tampered)
    assert policy is not None
    assert tampered.index(b"<head>") < policy.start() < tampered.index(b"<script>")
    directives = dict(d.strip().split(maxsplit=1) for d in policy[1].decode().split(";"))
    allowed = directives["script-src"].split()
    assert allowed == [_hash(_THEME.replace(b"\r\n", b"\n")), _hash(_DATA), _hash(_VIEWER)]
    assert _hash(_INJECTED) not in allowed


@pytest.mark.parametrize(
    "document",
    [
        _DOCUMENT.replace(_VIEWER, _INJECTED),
        _DOCUMENT.replace(b"</body>", b"<script>" + _INJECTED + b"</script></body>"),
        _DOCUMENT.replace(b"<script>", b'<script src="unexpected.js">', 1),
        _DOCUMENT.replace(b"<body>", b'<body><button onclick="void 0">Synthetic</button>'),
        _DOCUMENT.replace(b"</script></body>", b"</body>"),
        _DOCUMENT.replace(b"<script>", b"<!-- <script>", 1).replace(
            b"</script>", b"</script> -->", 1
        ),
        _DOCUMENT.replace(_DATA, _INJECTED),
        _DOCUMENT.replace(b"<body>", b"<body>\xff"),
    ],
    ids=[
        "modified-viewer",
        "extra-script",
        "external-script",
        "inline-handler",
        "unclosed-script",
        "hidden-script",
        "non-json-data",
        "invalid-utf8",
    ],
)
def test_unsafe_html_is_refused_without_publication(network, fake_cli, document):  # noqa: F811
    _, directory, _, _ = network
    fake_cli(document)
    assert "Could not safely hash the Archify HTML scripts" in _call(network)
    assert not (directory / "diagrams").exists()
