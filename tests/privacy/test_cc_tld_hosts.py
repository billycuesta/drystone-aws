"""Country-code host suffixes must not turn customer hosts into file names."""

import pytest

from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate
from drystone.privacy.redact import hostname_leaks


@pytest.mark.parametrize(
    "host",
    ["host.example.md", "svc.corp.py", "svc.corp.sh", "drystone.corp.py"],
)
def test_multilabel_country_code_hosts_are_redacted_and_blocked(host: str) -> None:
    assert Redactor().redact(host) == "<HOST_1>"
    assert hostname_leaks(host) == (host,)
    with pytest.raises(PrivacyLeakError, match="hostname"):
        privacy_gate(host)


@pytest.mark.parametrize("filename", ["main.py", "README.md", "setup.py"])
def test_single_label_python_and_markdown_files_stay_readable(filename: str) -> None:
    assert Redactor().redact(filename) == filename
    assert hostname_leaks(filename) == ()
    privacy_gate(filename)
