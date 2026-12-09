"""Suite-wide fixtures: keep the tests independent of the caller's environment."""

import pytest


@pytest.fixture(autouse=True)
def _hermetic_xdg_environment(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Keep configuration and data files inside each test's temporary directory."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg-config"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg-data"))


@pytest.fixture(autouse=True)
def _hermetic_color_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Colour output must come from each test's own setup, never from the shell.

    ``NO_COLOR`` and ``FORCE_COLOR`` change what the style and the panel render, so
    a runner that exports one of them (CI, some agent harnesses) made unrelated
    tests fail. Tests that exercise those variables set them explicitly.
    """
    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
