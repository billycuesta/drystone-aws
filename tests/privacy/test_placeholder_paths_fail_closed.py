"""An identifier placeholder does not make the rest of a path safe to share."""

import pytest

from drystone.privacy import privacy_gate, redact_for_sharing
from drystone.privacy.gate import PrivacyLeakError


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (
            "/Volumes/ClientX/drystone/projects/<PROJECT_1>/x",
            "<PATH>/drystone/projects/<PROJECT_1>/x",
        ),
        ("/srv/clientx/<PROJECT_1>/p.json", "<PATH_1>"),
        ("/mnt/data/<PROJECT_1>", "<PATH_1>"),
        (r"D:\Clients\Acme\<PROJECT_1>\p.json", "<PATH_1>"),
        (r"\\server\share\<PROJECT_1>", "<PATH_1>"),
        (r"\\<HOST_1>\share\<PROJECT_1>", "<PATH_1>"),
        (r"D:\<PROJECT_1>\literal.json", "<PATH_1>"),
        ("//server/share/<PROJECT_1>", "<PATH_1>"),
        ("/Users/alice-<PROJECT_1>/x", "<PATH_1>"),
        ("/Users/<USER_1>-alice/x", "<PATH_1>"),
        ("/evidence/<PROJECT_1>/users/alice/x", "<PATH_1>"),
        ("/Users/<USER_1>/home/alice/x", "<PATH_1>"),
        ("~/snaps/<SNAPSHOT_1>/Home/alice/x", "<PATH_1>"),
        ("<PATH>/drystone/<PROJECT_1>/users/alice/x", "<PATH_1>"),
        ("/srv/clientx/drystone/<PROJECT_1>/home/alice/x", "<PATH_1>"),
        ("/evidence-backup/<PROJECT_1>/x", "<PATH_1>"),
        ("/etc/clients/<PROJECT_1>/x", "<PATH_1>"),
        ("/<PROJECT_1>/x", "<PATH_1>"),
    ],
)
def test_private_placeholder_path_is_masked_and_blocked(path: str, expected: str) -> None:
    with pytest.raises(PrivacyLeakError, match="absolute-path"):
        privacy_gate(path)

    masked = redact_for_sharing(path)
    assert masked == expected
    assert redact_for_sharing(masked) == masked
    privacy_gate(masked)


@pytest.mark.parametrize(
    "path",
    [
        "/evidence/<ROLE_1>/result.json",
        "/aws/<ROLE_1>/result.json",
        "~/snaps/<SNAPSHOT_1>/evidence/x.json",
        "<PATH>/drystone/projects/<PROJECT_1>/project.json",
        "<PATH_1>/project.json",
        "<stdlib>/json/decoder.py",
        "/etc/ssl/<RESOURCE_1>/certs",
        "/Users/<USER_1>/home/<USER_2>/x",
        "/evidence/subdir/<PROJECT_1>/users/<USER_1>/x",
    ],
)
def test_public_placeholder_path_stays_readable(path: str) -> None:
    assert redact_for_sharing(path) == path
    privacy_gate(path)
