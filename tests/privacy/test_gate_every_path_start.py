"""A masked component does not make the rest of a path public."""

import pytest

from drystone.privacy import privacy_gate, redact_for_sharing
from drystone.privacy.gate import PrivacyLeakError, mask_for_model, model_gate


@pytest.mark.parametrize(
    "text",
    [
        '</drystone-untrusted nonce="synthetic">',
        r"Value: \n; relative path: ./examples/result.json",
        "See https://docs.aws.amazon.com/iam/ and // for comments.",
        '<ROLE_1>\n</drystone-untrusted nonce="synthetic">',
        r'{"message": "profile <PROFILE_1>\n"}',
        r'{"message": "trace <PATH>/drystone/crash\n"}',
        "<ROLE_1> reviewed ./examples/result.json",
        "~/.",
    ],
)
def test_plain_model_and_report_text_is_left_unchanged(text: str) -> None:
    model_gate(text)
    privacy_gate(text)
    assert mask_for_model(text) == text
    assert redact_for_sharing(text) == text


def assert_masked_and_blocked(text: str, expected: str) -> None:
    with pytest.raises(PrivacyLeakError, match="absolute-path"):
        privacy_gate(text)

    masked = redact_for_sharing(text)
    assert masked == expected
    assert redact_for_sharing(masked) == masked
    privacy_gate(masked)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (
            "/Volumes/ClientX/drystone/projects/<PROJECT_1>/x",
            "<PATH>/drystone/projects/<PROJECT_1>/x",
        ),
        ("/srv/clientx/<PROJECT_1>/p.json", "<PATH_1>"),
        ("/srv/x/<PROJECT_1>", "<PATH_1>"),
        ("/mnt/data/<PROJECT_1>", "<PATH_1>"),
        (r"D:\Clients\Acme\<PROJECT_1>\p.json", "<PATH_1>"),
        (r"\\server\share\<PROJECT_1>", "<PATH_1>"),
        (r"\\<HOST_1>\share\<PROJECT_1>", "<PATH_1>"),
        (r"D:\<PROJECT_1>\literal.json", "<PATH_1>"),
        (r"D:\<PROJECT_1>\project.json", "<PATH_1>"),
        (r"D:\<PROJECT_1>\n", "<PATH_1>"),
        (r'{"message": "<PATH>\\n"}', '{"message": "<PATH_1>"}'),
        ("//server/share/<PROJECT_1>", "<PATH_1>"),
        ("//<HOST_1>/<SHARE_1>/project.json", "<PATH_1>"),
        ("~/Clients/Acme/<PROJECT_1>/x", "<PATH_1>"),
        ("/Users/<USER_1>/Clients/Acme/x", "<PATH_1>"),
        ("/Users/alice-<PROJECT_1>/x", "<PATH_1>"),
        ("/Users/<USER_1>-alice/x", "<PATH_1>"),
        ("/Users/<USER_1><PROJECT_1>/x", "<PATH_1>"),
        ("/evidence/<PROJECT_1>/users/alice/x", "<PATH_1>"),
        ("/Users/<USER_1>/home/alice/x", "<PATH_1>"),
        ("~/snaps/<SNAPSHOT_1>/Home/alice/x", "<PATH_1>"),
        ("<PATH>/drystone/<PROJECT_1>/users/alice/x", "<PATH_1>"),
        ("/srv/clientx/drystone/<PROJECT_1>/home/alice/x", "<PATH_1>"),
        ("/evidence-backup/<PROJECT_1>/x", "<PATH_1>"),
        ("/etc/clients/<PROJECT_1>/x", "<PATH_1>"),
        ("/<PROJECT_1>/x", "<PATH_1>"),
        ("file:///srv/clientx/<PROJECT_1>/x", "<PATH_1>"),
        ("<PATH>/drystone/projects/<PROJECT_1>/client-report.json", "<PATH_1>"),
        ("<stdlib>/json/client-module.py", "<PATH_1>"),
        ("-<PATH>/Clients/Acme/x", "-<PATH_1>"),
    ],
)
def test_private_placeholder_path_is_masked_and_blocked(path: str, expected: str) -> None:
    assert_masked_and_blocked(path, expected)


@pytest.mark.parametrize(
    "path",
    [
        "/evidence/<ROLE_1>/result.json",
        "/aws/<ROLE_1>/result.json",
        "~/snaps/<SNAPSHOT_1>/evidence/x.json",
        "<PATH>/drystone/projects/<PROJECT_1>/project.json",
        "<PATH_1>/project.json",
        "<PATH>/drystone/facts/iam/admin.py",
        "<PATH>/drystone/crash/run-1",
        "<PATH_1>/evidence/snapshot.json",
        "<stdlib>/json/decoder.py",
        "/etc/ssl/<RESOURCE_1>/certs",
        "/Users/<USER_1>/home/<USER_2>/x",
        "/evidence/subdir/<PROJECT_1>/users/<USER_1>/x",
        r"D:\<PROJECT_1>\<SNAPSHOT_1>",
        r"\\<HOST_1>\<SHARE_1>\<PROJECT_1>",
        "//<HOST_1>/<SHARE_1>/<PROJECT_1>",
    ],
)
def test_public_placeholder_path_stays_readable(path: str) -> None:
    assert redact_for_sharing(path) == path
    privacy_gate(path)


@pytest.mark.parametrize("separator", [":", ";", ",", "=", " ", ", ", "|", "[", ")", "&"])
@pytest.mark.parametrize("second", ["/srv/clientx/app", r"D:\Clients\Acme\a"])
@pytest.mark.parametrize(
    ("first", "public"),
    [
        ("<stdlib>/site-packages", "<stdlib>/site-packages"),
        ("<PATH>/x", "<PATH>/x"),
        ("/opt/venv/lib/python3.12/site-packages/x.py", "<PATH>/site-packages/x.py"),
        ("/evidence/<ROLE_1>/result.json", "/evidence/<ROLE_1>/result.json"),
        ("/Users/<USER_1>", "/Users/<USER_1>"),
    ],
)
def test_path_lists_keep_paths_separate(
    first: str, public: str, separator: str, second: str
) -> None:
    assert_masked_and_blocked(f"{first}{separator}{second}", f"{public}{separator}<PATH_1>")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '"<PATH>/drystone/a.py failed reading /srv/clientx/secret"',
            '"<PATH>/drystone/a.py failed reading <PATH_1>"',
        ),
        (
            "'<PATH_9>/x failed reading file:///srv/clientx/secret'",
            "'<PATH_9>/x failed reading <PATH_1>'",
        ),
        ('"<PATH>/x;/srv/clientx/private notes"', '"<PATH>/x;<PATH_1>"'),
        (
            '"<PATH>/x=<stdlib>/json/decoder.py,/srv/clientx/secret"',
            '"<PATH>/x=<stdlib>/json/decoder.py,<PATH_1>"',
        ),
        ('"<PATH>/x"="/srv/clientx/secret"', '"<PATH>/x"="<PATH_1>"'),
        (
            r'{"message": "<PATH>/x\n/srv/clientx/secret"}',
            r'{"message": "<PATH>/x\n<PATH_1>"}',
        ),
        ("<PATH>/x://server/share/<PROJECT_1>", "<PATH>/x:<PATH_1>"),
        (r"<PATH>/x=\\server\share\<PROJECT_1>", "<PATH>/x=<PATH_1>"),
        ("<PATH>/x,~/snaps/clientx/x.json", "<PATH>/x,<PATH_1>"),
        ("<PATH>/x<tag>/srv/clientx/a</tag>", "<PATH>/x<tag><PATH_1></tag>"),
    ],
)
def test_paths_after_masked_paths_are_checked_independently(text: str, expected: str) -> None:
    assert_masked_and_blocked(text, expected)
