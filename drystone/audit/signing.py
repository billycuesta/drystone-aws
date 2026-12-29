"""Optional GPG signing for snapshot hash manifests."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SignatureResult:
    ok: bool
    message: str
    signer: str | None = None
    primary_signer: str | None = None


def sign_hashes(snapshot_dir: Path, key_id: str | None = None) -> SignatureResult:
    snapshot_dir = Path(snapshot_dir).resolve()
    output = snapshot_dir / "hashes.json.sig"
    argv = [
        "gpg",
        "--detach-sign",
        "--armor",
        "--output",
        str(output),
    ]
    if key_id:
        argv.extend(["--local-user", key_id])
    argv.append(str(snapshot_dir / "hashes.json"))
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            timeout=120,
            capture_output=True,
            text=True,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return SignatureResult(False, str(exc))
    if completed.returncode != 0:
        return SignatureResult(False, completed.stderr.strip() or "gpg signing failed")
    return SignatureResult(True, "signed")


_STATUS_PREFIX = "[GNUPG:] "
_FAILURE_STATUSES = frozenset(
    {"BADSIG", "ERRSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA", "NO_PUBKEY"}
)


def normalize_fingerprint(value: str) -> str:
    """Upper-case hex without whitespace, for exact fingerprint comparison."""
    return "".join(value.split()).upper()


def verify_signature(snapshot_dir: Path, *, expected_signer: str | None = None) -> SignatureResult:
    snapshot_dir = Path(snapshot_dir).resolve()
    signature = snapshot_dir / "hashes.json.sig"
    if not signature.exists():
        if expected_signer is not None:
            return SignatureResult(False, "signature is required but hashes.json.sig is missing")
        return SignatureResult(True, "not present")
    argv = [
        "gpg",
        "--batch",
        "--no-tty",
        # The keyring decides trust; a verification must never reach the network for keys.
        "--no-auto-key-retrieve",
        "--no-auto-key-locate",
        "--status-fd",
        "1",
        "--verify",
        str(signature),
        str(snapshot_dir / "hashes.json"),
    ]
    try:
        completed = subprocess.run(
            argv,
            shell=False,
            timeout=120,
            capture_output=True,
            text=True,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return SignatureResult(False, str(exc))
    if completed.returncode != 0:
        return SignatureResult(False, completed.stderr.strip() or "bad signature")
    validsig: list[list[str]] = []
    for line in (completed.stdout or "").splitlines():
        if not line.startswith(_STATUS_PREFIX):
            continue
        fields = line[len(_STATUS_PREFIX) :].split()
        if not fields:
            continue
        if fields[0] in _FAILURE_STATUSES:
            return SignatureResult(False, f"gpg reported {fields[0]}")
        if fields[0] == "VALIDSIG":
            validsig.append(fields[1:])
    if len(validsig) != 1 or not validsig[0]:
        return SignatureResult(False, "gpg did not report exactly one VALIDSIG for the signature")
    fields = validsig[0]
    signer = normalize_fingerprint(fields[0])
    primary = normalize_fingerprint(fields[-1]) if len(fields) >= 10 else None
    if expected_signer is not None:
        expected = normalize_fingerprint(expected_signer)
        if expected not in {signer, primary}:
            actual = signer if primary in (None, signer) else f"{signer} (primary {primary})"
            return SignatureResult(
                False,
                f"signer mismatch: expected {expected}, got {actual}",
                signer=signer,
                primary_signer=primary,
            )
    return SignatureResult(True, "valid", signer=signer, primary_signer=primary)
