"""Organization ids are masked in live reads like the management account."""

from pathlib import Path

import pytest

from drystone.privacy.account_aliases import mask_tool_accounts

ORGANIZATION = "o-exampleorgid"
OWN = "111122223333"
FOREIGN = "987654321098"


@pytest.fixture
def directory(tmp_path: Path) -> Path:
    path = tmp_path / "aliases"
    path.mkdir(mode=0o700)
    return path


@pytest.mark.parametrize(
    "language,plain",
    [("en", "organization id"), ("es", "id de organización")],
)
def test_organization_id_is_masked_in_plain_text(directory, language, plain):
    text = f"Organization {ORGANIZATION} contains the audited account {OWN}."

    masked = mask_tool_accounts(text, directory, OWN, language)

    assert ORGANIZATION not in masked
    assert plain in masked
    assert OWN in masked


def test_organization_id_is_masked_inside_arns(directory):
    text = (
        f"arn:aws:organizations::{FOREIGN}:organization/{ORGANIZATION} "
        f"and arn:aws:organizations::{OWN}:organization/{ORGANIZATION}"
    )

    masked = mask_tool_accounts(text, directory, OWN, "en")

    assert ORGANIZATION not in masked
    assert masked.count("organization/organization-id") == 2
    assert f"arn:aws:organizations::{OWN}:organization/" in masked
    assert FOREIGN not in masked


def test_organization_id_masking_keeps_management_account_masking(directory):
    management = "210987654321"
    (directory / ".account-alias-manager").write_text(management)
    (directory / ".account-alias-manager").chmod(0o600)
    text = f"{ORGANIZATION} {management} {FOREIGN}"

    masked = mask_tool_accounts(text, directory, OWN, "en")

    assert ORGANIZATION not in masked
    assert management not in masked
    assert "management account" in masked
    assert FOREIGN not in masked
