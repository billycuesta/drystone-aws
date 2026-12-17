"""Update notice: release comparison, cache, failure handling and the call sites."""

import importlib.metadata
import io
import json
import stat
import threading
import urllib.request
from types import SimpleNamespace

import pytest

from drystone.cli import update_check
from drystone.cli.main import main

REAL_FETCH = update_check.fetch_latest_version
REAL_EDITABLE = update_check._editable_checkout
NOW = 1_800_000_000.0
DAY = 24 * 60 * 60
RELEASE_LINE = (
    "A newer Drystone release is available (0.2.0; you have 0.1.0). "
    "Update with: git -C {path} pull && uv tool install --editable {path} --reinstall"
)


class Tty(io.StringIO):
    def isatty(self) -> bool:
        return True


class FakeResponse:
    def __init__(self, body: bytes) -> None:
        self.body = body

    def read(self, _size: int = -1) -> bytes:
        return self.body

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_: object) -> None:
        return None


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    monkeypatch.delenv(update_check.DISABLE_ENV, raising=False)
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    calls: list[int] = []

    def fetch() -> str:
        calls.append(1)
        return "0.2.0"

    monkeypatch.setattr(update_check, "_installed_version", lambda: "0.1.0")
    monkeypatch.setattr(update_check, "_editable_checkout", lambda: checkout)
    monkeypatch.setattr(update_check, "fetch_latest_version", fetch)
    cache = tmp_path / "data" / "drystone" / update_check.CACHE_FILENAME
    return SimpleNamespace(checkout=checkout, calls=calls, cache=cache)


def notify(err, language: str = "en", now: float = NOW) -> None:
    update_check.notify_if_outdated(err, language, now=lambda: now)


def test_newer_release_prints_one_line_with_the_editable_update_command(env):
    err = Tty()

    notify(err)

    path = str(env.checkout)
    assert err.getvalue() == RELEASE_LINE.format(path=path) + "\n"
    assert env.calls == [1]
    assert json.loads(env.cache.read_text()) == {"checked_at": NOW, "latest": "0.2.0"}
    assert stat.S_IMODE(env.cache.stat().st_mode) == 0o600


@pytest.mark.parametrize(
    ("installed", "latest", "notice"),
    [("0.1.0", "0.1.0", False), ("0.2.0", "0.1.0", False), ("0.9.0", "0.10.0", True)],
)
def test_only_a_strictly_newer_release_is_announced(monkeypatch, env, installed, latest, notice):
    monkeypatch.setattr(update_check, "_installed_version", lambda: installed)
    monkeypatch.setattr(update_check, "fetch_latest_version", lambda: latest)
    err = Tty()

    notify(err)

    assert bool(err.getvalue()) is notice


def test_spanish_message_uses_the_same_command(env):
    err = Tty()

    notify(err, "es")

    path = str(env.checkout)
    assert err.getvalue() == (
        f"Hay una versión nueva de Drystone (0.2.0; tienes 0.1.0). Actualiza con: "
        f"git -C {path} pull && uv tool install --editable {path} --reinstall\n"
    )


def test_non_editable_install_shows_the_release_url(monkeypatch, env):
    monkeypatch.setattr(update_check, "_editable_checkout", lambda: None)
    err = Tty()

    notify(err)

    assert err.getvalue() == (
        "A newer Drystone release is available (0.2.0; you have 0.1.0): "
        "https://github.com/billycuesta/drystone-aws/releases/latest\n"
    )


def test_fresh_cache_is_used_without_network(env):
    env.cache.parent.mkdir(parents=True)
    env.cache.write_text(json.dumps({"checked_at": NOW - 3600, "latest": "0.2.0"}))
    err = Tty()

    notify(err)

    assert env.calls == []
    assert err.getvalue().startswith("A newer Drystone release is available")


def test_cache_older_than_a_day_is_refreshed(env):
    env.cache.parent.mkdir(parents=True)
    env.cache.write_text(json.dumps({"checked_at": NOW - DAY - 1, "latest": "0.1.0"}))
    err = Tty()

    notify(err)

    assert env.calls == [1]
    assert "0.2.0" in err.getvalue()


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        json.dumps({"checked_at": "yesterday", "latest": "0.2.0"}),
        json.dumps({"checked_at": NOW + DAY, "latest": "0.2.0"}),
        json.dumps({"checked_at": NOW, "latest": "latest"}),
        json.dumps(["checked_at"]),
    ],
)
def test_damaged_cache_is_treated_as_stale(env, content):
    env.cache.parent.mkdir(parents=True)
    env.cache.write_text(content)

    notify(Tty())

    assert env.calls == [1]


@pytest.mark.parametrize("value", ["1", "yes"])
def test_environment_switch_disables_the_check(monkeypatch, env, value):
    monkeypatch.setenv(update_check.DISABLE_ENV, value)
    err = Tty()

    notify(err)

    assert env.calls == [] and err.getvalue() == ""


def test_empty_environment_switch_keeps_the_check(monkeypatch, env):
    monkeypatch.setenv(update_check.DISABLE_ENV, "")
    err = Tty()

    notify(err)

    assert env.calls == [1] and err.getvalue() != ""


def test_non_tty_stderr_never_fetches(env):
    err = io.StringIO()

    notify(err)

    assert env.calls == [] and err.getvalue() == ""
    assert not env.cache.exists()


@pytest.mark.parametrize(
    "failure",
    [
        OSError("offline"),
        TimeoutError("slow"),
        b"not json",
        b'{"tag_name": "latest"}',
        b'{"tag_name": "v1.2"}',
        b'{"tag_name": 3}',
        b"[]",
    ],
)
def test_fetch_failures_are_silent(monkeypatch, failure):
    def urlopen(request, timeout=None):
        if isinstance(failure, BaseException):
            raise failure
        return FakeResponse(failure)

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    assert REAL_FETCH() is None


def test_fetch_uses_the_public_endpoint_with_a_generic_request(monkeypatch):
    seen = {}

    def urlopen(request, timeout=None):
        seen["url"] = request.full_url
        seen["timeout"] = timeout
        seen["agent"] = request.get_header("User-agent")
        seen["auth"] = request.get_header("Authorization")
        return FakeResponse(b'{"tag_name": "v0.2.0"}')

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)

    assert REAL_FETCH() == "0.2.0"
    assert seen == {
        "url": "https://api.github.com/repos/billycuesta/drystone-aws/releases/latest",
        "timeout": 2.0,
        "agent": "drystone-update-check",
        "auth": None,
    }


def test_a_stalled_fetch_is_abandoned_at_the_deadline(monkeypatch, env, tmp_path):
    release = threading.Event()
    monkeypatch.setattr(update_check, "TIMEOUT_SECONDS", 0.05)
    monkeypatch.setattr(update_check, "fetch_latest_version", lambda: release.wait(5) and "0.2.0")
    err = Tty()
    try:
        notify(err)
    finally:
        release.set()

    assert err.getvalue() == ""
    assert json.loads(env.cache.read_text()) == {"checked_at": NOW, "latest": None}


def test_unexpected_errors_never_escape(monkeypatch, env):
    def broken() -> str:
        raise RuntimeError("boom")

    monkeypatch.setattr(update_check, "_installed_version", broken)
    err = Tty()

    notify(err)

    assert err.getvalue() == ""


def test_editable_checkout_is_read_from_direct_url(monkeypatch, tmp_path):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    direct = {"url": checkout.as_uri(), "dir_info": {"editable": True}}
    monkeypatch.setattr(
        importlib.metadata,
        "distribution",
        lambda name: SimpleNamespace(read_text=lambda _: json.dumps(direct)),
    )

    assert REAL_EDITABLE() == checkout

    direct["dir_info"] = {"editable": False}
    assert REAL_EDITABLE() is None

    direct = {"url": "https://example.invalid/drystone.tar.gz"}
    assert REAL_EDITABLE() is None


def test_audit_and_project_list_call_the_check_and_mcp_or_hook_do_not(monkeypatch, env):
    calls: list[str] = []
    monkeypatch.setattr(
        update_check,
        "notify_if_outdated",
        lambda err, language, **_: calls.append(language),
    )
    monkeypatch.setattr("drystone.mcp.launcher.launch_audit", lambda *a, **k: None)
    monkeypatch.setattr("drystone.mcp.server.serve_project", lambda *a, **k: None)
    monkeypatch.setattr("drystone.mcp.scribe.hook.run_hook", lambda *a, **k: 0)
    codes = [
        main(list(args), out=io.StringIO(), err=io.StringIO())
        for args in (
            ["audit", "synthetic-project"],
            ["audit", "--new", "Synthetic project"],
            ["project", "list"],
            ["mcp", "--project", "synthetic-project"],
            ["hook", "stop"],
        )
    ]

    assert codes == [0, 0, 0, 0, 0]
    assert len(calls) == 3
