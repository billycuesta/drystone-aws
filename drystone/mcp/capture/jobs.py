"""Atomic, project-local capture state shared by the MCP server and worker."""

import fcntl
import os
import re
import stat
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from io import TextIOBase
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from drystone.core.files import atomic_write_text
from drystone.core.locks import acquire_file_lock
from drystone.core.patterns import AWS_REGION, EVIDENCE_KEY

PROGRESS_LIMIT = 30
_PROGRESS_WIDTH = 1024
_JOB_ID = re.compile(r"[0-9a-f]{32}")

FinishedStatus = Literal["awaiting_regions", "completed", "failed", "interrupted"]


class RegionReason(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    resource_count: int | None = Field(ge=0)
    main_types: tuple[Annotated[str, Field(pattern=EVIDENCE_KEY)], ...] = Field(max_length=3)
    previously_confirmed: bool


class InventoryResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot: str
    account_id: str = Field(pattern=r"^[0-9]{12}$")
    signing: Literal["signed", "not requested"]
    summary: tuple[str, ...]
    proposed_regions: tuple[str, ...]
    enabled_regions: tuple[str, ...]
    gaps: tuple[str, ...]
    # Jobs saved before region reasons were recorded still need to be readable.
    region_reasons: dict[Annotated[str, Field(pattern=AWS_REGION)], RegionReason] = Field(
        default_factory=dict
    )


class SnapshotTarget(BaseModel):
    """The account and inputs fixed when the capture request is accepted."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    account_id: str = Field(pattern=r"^[0-9]{12}$")
    partition: str
    profile: str | None
    regions: tuple[str, ...]
    inventory: str | None
    full: str | None = None


class CollectionResult(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot: str
    signing: Literal["signed", "not requested"]
    collected: int
    gaps_by_status: dict[str, int]
    retryable: int
    affected_points: int | None = None
    marked_phases: int | None = None
    recovered: tuple[str, ...] = ()
    still_failed: tuple[str, ...] = ()

    @model_validator(mode="before")
    @classmethod
    def discard_legacy_reopened_phases(cls, value: object) -> object:
        # A count of historical reopens is not a count of later-evidence marks.
        if isinstance(value, dict) and "reopened_phases" in value:
            return {key: field for key, field in value.items() if key != "reopened_phases"}
        return value


class Job(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    kind: str
    status: Literal["running"] | FinishedStatus
    pid: int = Field(gt=0)
    started_at: datetime
    finished_at: datetime | None = None
    progress: tuple[str, ...] = ()
    result: InventoryResult | CollectionResult | None = None
    failure: str | None = None
    confirmed_regions: tuple[str, ...] = ()
    target: SnapshotTarget | None = None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class JobStore:
    def __init__(self, directory: Path) -> None:
        self.path = directory / "mcp" / "jobs"

    @contextmanager
    def locked(self) -> Iterator[None]:
        """Serialize starts, updates and final decisions across processes."""
        for directory in (self.path.parent.parent, self.path.parent, self.path):
            if directory.is_symlink():
                raise OSError("capture directory must not be a symlink")
            if directory != self.path.parent.parent:
                directory.mkdir(mode=0o700, exist_ok=True)
        fd = os.open(self.path / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("capture lock must be a regular file")
            acquire_file_lock(
                fd,
                fcntl.LOCK_EX,
                timeout_seconds=10,
                retry_seconds=0.05,
                timeout_message="timed out waiting for capture state",
                timeout_error=TimeoutError,
            )
            yield
        finally:
            os.close(fd)

    def _write(self, job: Job) -> Job:
        atomic_write_text(self.path / f"{job.id}.json", job.model_dump_json() + "\n", mode=0o600)
        return job

    def _read(self, job_id: str) -> Job | None:
        if _JOB_ID.fullmatch(job_id) is None:
            return None
        try:
            fd = os.open(self.path / f"{job_id}.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("capture job must be a regular file")
            job = Job.model_validate_json(stream.read())
        if job.id != job_id:
            raise ValueError("capture job identifier does not match its filename")
        return job

    def read(self, job_id: str) -> Job | None:
        if not self.path.exists():
            return None
        with self.locked():
            return self.read_locked(job_id)

    def read_locked(self, job_id: str) -> Job | None:
        return self._check_worker(self._read(job_id))

    def latest(self) -> Job | None:
        if not self.path.exists():
            return None
        with self.locked():
            return self.latest_locked()

    def latest_locked(self, *, kind: str | None = None) -> Job | None:
        jobs = (self._read(path.stem) for path in self.path.glob("*.json"))
        latest = max(
            (job for job in jobs if job is not None and (kind is None or job.kind == kind)),
            key=lambda job: (job.started_at, job.id),
            default=None,
        )
        return self._check_worker(latest)

    def _check_worker(self, job: Job | None) -> Job | None:
        if job is not None and job.status == "running" and not _alive(job.pid):
            return self.finish(job.id, "interrupted")
        return job

    def create(self, kind: str, *, pid: int, target: SnapshotTarget | None = None) -> Job:
        return self._write(
            Job(
                id=uuid4().hex,
                kind=kind,
                status="running",
                pid=pid,
                started_at=datetime.now(UTC),
                target=target,
            )
        )

    def set_pid(self, job_id: str, pid: int) -> Job:
        job = self._require(job_id)
        return self._write(job.model_copy(update={"pid": pid}))

    def finish(
        self,
        job_id: str,
        status: FinishedStatus,
        *,
        result: InventoryResult | CollectionResult | None = None,
        failure: str | None = None,
        confirmed_regions: tuple[str, ...] | None = None,
    ) -> Job:
        job = self._require(job_id)
        finished = self._write(
            job.model_copy(
                update={
                    "status": status,
                    "finished_at": datetime.now(UTC),
                    "result": job.result if result is None else result,
                    "failure": failure,
                    "confirmed_regions": (
                        job.confirmed_regions if confirmed_regions is None else confirmed_regions
                    ),
                }
            )
        )

        if status == "completed" and isinstance(result, CollectionResult):
            from drystone.mcp.ui_state import refresh_ui_state

            # The worker has committed the snapshot and revalidation entries. The
            # mod can now pick them up on its next poll without another MCP call.
            refresh_ui_state(self.path.parent.parent)
        return finished

    def _require(self, job_id: str) -> Job:
        job = self._read(job_id)
        if job is None:
            raise ValueError("unknown capture job")
        return job

    def append_progress(self, job_id: str, lines: tuple[str, ...]) -> None:
        with self.locked():
            job = self._require(job_id)
            if job.status == "running":
                tail = (*job.progress, *(line[:_PROGRESS_WIDTH] for line in lines))[
                    -PROGRESS_LIMIT:
                ]
                self._write(job.model_copy(update={"progress": tail}))


class ProgressLog(TextIOBase):
    """Append CLI carriage-return progress updates to the job's bounded log."""

    def __init__(self, store: JobStore, job_id: str) -> None:
        self.store = store
        self.job_id = job_id

    def write(self, text: str) -> int:
        lines = tuple(line for part in text.splitlines() if (line := part.strip()))
        if lines:
            self.store.append_progress(self.job_id, lines)
        return len(text)
