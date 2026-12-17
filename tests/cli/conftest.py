"""Keep the update notice from reaching the network or the real data directory in CLI tests."""

import pytest

from drystone.cli.update_check import DISABLE_ENV


@pytest.fixture(autouse=True)
def _no_update_check(monkeypatch):
    monkeypatch.setenv(DISABLE_ENV, "1")
