"""Operations behind the menu and subcommands, kept free of prompts.

Functions accept their session, paths, and output stream as arguments so tests
can drive them without AWS or a terminal.
"""

import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from drystone.audit.integrity import VerificationReport, verify_snapshot
from drystone.collect import CollectionProgress, retry_config
from drystone.core.patterns import AWS_REGION

ORIGIN_WARNING = "warning: snapshot is only self-consistent; origin is NOT authenticated"
ORIGIN_FLAG_ADVICE = " (use --root, --require-signature, or --signer)"


def has_origin_anchor(report: VerificationReport, root: str | None) -> bool:
    return root is not None or report.signature_valid


def verify_for_load(
    snapshot_dir: Path,
    err: TextIO,
    *,
    root: str | None = None,
    require_signature: bool = False,
    signer: str | None = None,
    warn_missing: bool = False,
    offer_origin_options: bool = False,
    verification_cache: dict[Any, VerificationReport] | None = None,
) -> bool:
    """Warn about local integrity and origin before consuming snapshot data.

    Return whether integrity failed; callers decide whether to proceed.
    """
    if not snapshot_dir.exists():
        return False  # Leave the missing-directory diagnostic to the loader.
    if not (snapshot_dir / "hashes.json").exists():
        print("no integrity guarantee: snapshot has no hashes.json", file=err)
        return warn_missing
    require = require_signature or signer is not None
    # A stricter request must never reuse a weaker report: key by every verify input.
    cache_key = (snapshot_dir, root, require, signer)
    if verification_cache is not None and cache_key in verification_cache:
        report = verification_cache[cache_key]
    else:
        report = verify_snapshot(
            snapshot_dir,
            expected_root=root,
            require_signature=require,
            expected_signer=signer,
        )
        if verification_cache is not None:
            verification_cache[cache_key] = report
            # Path key: latest report, read by callers that only know the snapshot.
            verification_cache[snapshot_dir] = report
    if not report.ok:
        print("warning: snapshot integrity verification failed", file=err)
        return True
    if not has_origin_anchor(report, root):
        print(ORIGIN_WARNING + (ORIGIN_FLAG_ADVICE if offer_origin_options else ""), file=err)
    return False


SessionFactory = Callable[[str | None], Any]


@dataclass(frozen=True)
class Identity:
    account_id: str
    arn: str
    partition: str


def boto3_session(profile: str | None) -> Any:
    import boto3

    return boto3.session.Session(profile_name=profile)


def available_profiles() -> list[str]:
    import boto3

    return sorted(boto3.session.Session().available_profiles)


def parse_regions(text: str) -> tuple[str, ...]:
    """Split a comma/space separated list and validate every AWS region name shape."""
    regions = tuple(dict.fromkeys(part for part in text.replace(",", " ").split() if part))
    if not regions:
        raise ValueError("at least one region is required")
    invalid = [region for region in regions if not AWS_REGION.fullmatch(region)]
    if invalid:
        raise ValueError(f"invalid region name: {', '.join(invalid)}")
    return regions


def validate_regions_available(
    regions: tuple[str, ...], session: Any, partition: str
) -> tuple[str, ...]:
    """Reject syntactically valid names that are not real AWS regions."""
    try:
        available = set(session.get_available_regions("ec2", partition_name=partition))
    except TypeError:
        available = set(session.get_available_regions("ec2"))
    except Exception as exc:  # noqa: BLE001 - turn botocore model errors into user input errors
        raise ValueError(f"could not validate AWS regions: {exc}") from exc
    unknown = [region for region in regions if region not in available]
    if unknown:
        raise ValueError(
            f"unknown AWS region: {', '.join(unknown)} "
            "(if it is a recently launched region, update boto3)"
        )
    return regions


def resolve_identity(session: Any) -> Identity:
    """Ask STS who the credentials belong to."""
    region = session.region_name or "us-east-1"
    sts = session.client("sts", region_name=region, config=retry_config())
    identity = sts.get_caller_identity()
    arn = identity["Arn"]
    return Identity(account_id=identity["Account"], arn=arn, partition=arn.split(":")[1])


def make_progress_printer(out: TextIO) -> Callable[[CollectionProgress], None]:
    """Render collector progress on one terminal line without external dependencies."""
    started = time.monotonic()
    shown = 0

    def render(progress: CollectionProgress) -> None:
        nonlocal shown
        columns = shutil.get_terminal_size((80, 24)).columns
        percent = int((progress.completed / progress.total) * 100) if progress.total else 100
        eta = ""
        if progress.completed and progress.completed < progress.total:
            elapsed = time.monotonic() - started
            remaining = int((elapsed / progress.completed) * (progress.total - progress.completed))
            eta = f" ETA {remaining}s"
        label = ""
        if progress.collector == "ec2" and progress.region == "global":
            label = " Listing enabled regions"
        elif progress.collector == "inventory":
            label = f" Inventory · {progress.region}"
        elif progress.collector == "inventory_global":
            label = " Global inventory"
        elif progress.collector:
            label = f" Snapshot · {progress.region}"
        width = max(5, min(30, columns - 50 - len(label)))
        filled = int(width * percent / 100)
        bar = "#" * filled + "-" * (width - filled)
        line = (
            f"Collecting evidence [{bar}] {percent:3d}% "
            f"{progress.completed}/{progress.total}{label}{eta}"
        )[: columns - 1]
        # Pad to the longest line shown so a shorter update never leaves stale characters.
        try:
            out.write("\r" + line.ljust(shown))
            shown = max(shown, len(line))
            if progress.completed >= progress.total:
                out.write("\n")
            out.flush()
        except OSError:
            # A closed terminal or pipe must not abort the collection.
            pass

    return render
