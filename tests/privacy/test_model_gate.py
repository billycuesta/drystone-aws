import pytest

from drystone import privacy
from drystone.ai.safety import CredentialLeakError


@pytest.mark.parametrize(
    "value",
    [
        "123456789012",
        "arn:aws:iam::123456789012:role/team/audit-reader",
        "10.0.0.0/16",
        "10.0.1.2",
        "fd00::/56",
        "fd00::1",
        "audit.corp.internal",
        "vpc-audit-network",
    ],
)
def test_model_policy_preserves_topology_and_identifiers(value):
    text = f'Observed "{value}"'
    privacy.model_gate(text)
    assert privacy.mask_for_model(text) == text


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("Access key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
        ('{"SecretAccessKey": "planted-short-value"}', "planted-short-value"),
        ("session_token=planted-session-value", "planted-session-value"),
        ("Bearer planted-token", "planted-token"),
    ],
)
def test_model_policy_rejects_credentials_and_gates_masked_text(text, secret):
    original = f"{text}\nVPC 10.0.0.0/16"
    with pytest.raises(CredentialLeakError, match="credential"):
        privacy.model_gate(original)
    masked = privacy.mask_for_model(original)
    assert "10.0.0.0/16" in masked
    assert secret not in masked
    assert "<secret:" in masked
    privacy.model_gate(masked)


@pytest.mark.parametrize(
    "private_path", ["/Users/auditor/private.txt", r"C:\Users\auditor\private.txt"]
)
def test_model_policy_rejects_private_paths_and_gates_masked_text(private_path):
    original = f'Log from "{private_path}" about audit.corp.internal in 123456789012'
    with pytest.raises(privacy.PrivacyLeakError, match="absolute-path"):
        privacy.model_gate(original)
    masked = privacy.mask_for_model(original)
    assert "audit.corp.internal in 123456789012" in masked
    assert private_path not in masked
    privacy.model_gate(masked)
