"""Opt-in end-to-end rendering and Chrome network observation, using synthetic evidence."""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess

import pytest

from drystone.diagrams.archify import ArchifyUnavailable, archify_location
from tests.mcp.test_diagram_tools import _call, network  # noqa: F401

pytestmark = pytest.mark.skipif(
    os.environ.get("DRYSTONE_REAL_ARCHIFY") != "1",
    reason="opt in with DRYSTONE_REAL_ARCHIFY=1 and install Archify, Node and Chrome",
)

_CHECK_NETWORK = """
import { pathToFileURL } from 'node:url';
const [modulePath, artifact] = process.argv.slice(2);
const { findChrome, ChromeVisualBrowser } = await import(pathToFileURL(modulePath));
const chrome = findChrome();
if (!chrome) process.exit(77);
if (!artifact) {
    console.log(chrome);
    process.exit(0);
}
const browser = new ChromeVisualBrowser(chrome);
try {
    const session = await browser.sessionPromise;
    const requests = [];
    const unsubscribe = browser.cdp.subscribe(event => {
        if (event.sessionId === session && event.method === 'Network.requestWillBeSent') {
            const url = event.params.request.url;
            if (/^(https?|wss?|ftp):/i.test(url)) requests.push(url);
        }
    });
    await browser.cdp.send('Network.enable', {}, session);
    // Observe attempts but do not let an unexpected regression contact a server.
    await browser.cdp.send('Network.setBlockedURLs', {
        urls: ['http://*', 'https://*', 'ws://*', 'wss://*', 'ftp://*'],
    }, session);
    await browser.inspect({ artifactPath: artifact, width: 1280, height: 900, theme: 'light' });
    const viewer = await browser.cdp.send('Runtime.evaluate', {
        expression: `Boolean(window.Archify && document.querySelector('.diagram-container svg'))`,
        returnByValue: true,
    }, session);
    if (viewer.result.value !== true) throw new Error('Archify viewer did not initialize');
    unsubscribe();
    console.log(JSON.stringify(requests));
} finally {
    await browser.close();
}
"""


def test_real_archify_delivers_html_with_no_network_requests(network, tmp_path, monkeypatch):  # noqa: F811
    node = shutil.which("node")
    try:
        location = archify_location()
    except ArchifyUnavailable:
        pytest.skip("Archify is not installed")
    visual_check = location.with_name("visual-check.mjs")
    if node is None or not visual_check.is_file():
        pytest.skip("Install Node and point DRYSTONE_ARCHIFY to the installed Archify CLI module")
    args = [node, "--input-type=module", "-", str(visual_check)]
    env = os.environ | {"ARCHIFY_UPDATE_CHECK_DISABLED": "1"}
    check = subprocess.run(args, input=_CHECK_NETWORK, text=True, capture_output=True, timeout=20)
    if check.returncode == 77:
        pytest.skip("Chrome/Chromium is not installed")
    assert check.returncode == 0, check.stderr
    # Keep both the finalize browser and the observing browser offline, even if the
    # candidate unexpectedly loads an external resource during finalize.
    chrome = tmp_path / "offline-chrome"
    chrome.write_text(
        '#!/bin/sh\nexec "$DRYSTONE_TEST_CHROME" --proxy-server=http://127.0.0.1:9 '
        '--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE localhost" "$@"\n'
    )
    chrome.chmod(0o700)
    env.update(ARCHIFY_CHROME=str(chrome), DRYSTONE_TEST_CHROME=check.stdout.strip())
    monkeypatch.setenv("ARCHIFY_CHROME", env["ARCHIFY_CHROME"])
    monkeypatch.setenv("DRYSTONE_TEST_CHROME", env["DRYSTONE_TEST_CHROME"])

    _, directory, candidate, _ = network
    component = candidate["components"][0]
    valid_type = component["type"]
    component["type"] = "not-an-archify-type"
    failure = _call(network)
    assert "Repair the candidate" in failure and "components.0.type" in failure, failure
    assert not (directory / "diagrams").exists()
    component["type"] = valid_type
    response = _call(network)
    assert "Diagram created:" in response, response
    (html,) = (directory / "diagrams").glob("*.html")
    document = html.read_text(encoding="utf-8")
    policy = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', document)
    assert policy is not None
    assert document.index("<head>") < policy.start() < document.index("<script>")
    directives = {part.split()[0]: part.split()[1:] for part in policy[1].split(";")}
    assert directives == {
        "default-src": ["'none'"],
        "script-src": [
            "'sha256-" + base64.b64encode(hashlib.sha256(source.encode()).digest()).decode() + "'"
            for source in re.findall(r"<script\b[^>]*>(.*?)</script>", document, re.DOTALL)
        ],
        "style-src": ["'unsafe-inline'"],
        "img-src": ["data:", "blob:"],
        "font-src": ["data:"],
        "connect-src": ["'none'"],
        "base-uri": ["'none'"],
        "form-action": ["'none'"],
    }
    result = subprocess.run(
        [*args, str(html)],
        input=_CHECK_NETWORK,
        text=True,
        capture_output=True,
        timeout=35,
        env=env,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == []
