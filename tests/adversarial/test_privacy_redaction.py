"""Privacy redaction boundaries and hostname detection for retained helpers."""

import pytest

from drystone.privacy import PrivacyLeakError, Redactor, privacy_gate
from drystone.privacy.redact import hostname_leaks


@pytest.mark.parametrize(
    "host",
    [
        "db01.acme.corp.xyz",
        "vault.prod.acme",
        "host.customer.app",
        "DB01.ACME.CORP.XYZ",
        "db01.acme.corp.xyz:443",
        "db01.acme.corp.xyz/path",
    ],
)
def test_unknown_hostname_is_redacted_and_rejected_before_redaction(host: str) -> None:
    redactor = Redactor()
    output = redactor.redact(host)
    assert host.lower() not in output.lower()
    with pytest.raises(PrivacyLeakError, match="hostname"):
        privacy_gate(host)
    privacy_gate(output)
    assert redactor.restore(output) == host


def test_public_dotted_vocabulary_and_versions_remain_readable() -> None:
    text = "Python 3.12.1 hashes.json drystone.cli.main kms.amazonaws.com 1.2.3.4 v1.10"
    output = Redactor().redact(text)
    assert "Python 3.12.1" in output
    assert "hashes.json" in output
    assert "drystone.cli.main" in output
    assert "kms.amazonaws.com" in output
    assert "v1.10" in output
    assert "1.2.3.4" not in output
    privacy_gate(output)


@pytest.mark.parametrize(
    "host",
    ["ssl.acme.internal", "json.customer.app", "urllib3.vault.prod", "db01.acme.sh"],
)
def test_generic_module_prefixes_and_script_suffix_do_not_hide_customer_hosts(host: str) -> None:
    """Hosts that merely start with a module name or end in .sh are still hostnames."""
    assert hostname_leaks(f"connect to {host} failed") == (host,)


@pytest.mark.parametrize(
    "text",
    [
        "ssl.SSLError: handshake failed",
        "json.decoder.JSONDecodeError: bad",
        "urllib3.exceptions.MaxRetryError",
        "run install.sh first",
    ],
)
def test_module_exceptions_and_script_names_stay_readable(text: str) -> None:
    assert hostname_leaks(text) == ()
